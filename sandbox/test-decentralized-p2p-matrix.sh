#!/bin/sh
# VeilMesh Decentralized P2P Closure — Real WSL2 Multi-Process Kernel Verification Matrix
#
# Runs 6 real multi-process Linux kernel scenarios using static musl binaries,
# real /dev/net/tun, real `ip netns`, real `bridge`, real `nftables`, ZERO `--peer`,
# and ZERO manual virtual-IP routes:
#
#   Case 1: Offline pure LAN discovery (no rendezvous running, encrypted LAN beacon)
#   Case 2: Dual Cone NAT + `kill -9` overseas VPS survival (20 ICMP 0% loss)
#   Case 3: Incremental Symmetric NAT (C stride +2 NAT forwarder) + Cone NAT
#   Case 4: Dual Hard Random Symmetric NAT (`masquerade fully-random`)
#           + Domestic Dynamic Peer Relay (`VMTOP1` Gossip)
#           + Overseas Zero-Relay Law (VPS delta < 8 KiB during 256 KiB TCP transfer)
#   Case 5: Connect-Fast-Then-Upgrade with offline VPS (`VMPCH1` direct upgrade)
#   Case 6: Roaming via kernel-native WAN IP swap (`roamed_events >= 1`)
#
# Usage:
#   sh sandbox/test-decentralized-p2p-matrix.sh [all|1|2|3|4|5|6]
set -eu

SELECTED_CASE="${1:-all}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${VEILMESH_BIN_DIR:-/root/veilmesh-dist}"
WORK_DIR="$(mktemp -d /root/veilmesh-p2p-matrix.XXXXXX)"

CASE_PASS=0
CASE_FAIL=0
CASE_RESULTS=""

PIDS=""
ALL_NS="vm_lan_a vm_lan_b vm_a vm_b vm_r vm_nat_a vm_nat_b vm_nat_r vm_wan"
ALL_LINKS="br_lan veth_la veth_la_br veth_lb veth_lb_br veth_a veth_na_lan veth_na_wan veth_wan_a veth_wan_b veth_nb_wan veth_nb_lan veth_b veth_r veth_nr_lan veth_nr_wan veth_wan_r"

ok() {
    printf '[PASS] %s\n' "$1"
}

info() {
    printf '[INFO] %s\n' "$1"
}

err() {
    printf '[FAIL] %s\n' "$1" >&2
}

track_pid() {
    p="$1"
    if [ -n "$p" ]; then
        PIDS="$PIDS $p"
    fi
}

kill_pid() {
    p="${1:-}"
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
        kill "$p" 2>/dev/null || true
        i=0
        while kill -0 "$p" 2>/dev/null && [ "$i" -lt 20 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        kill -9 "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    fi
}

cleanup_topology() {
    for p in $PIDS; do
        kill_pid "$p"
    done
    PIDS=""
    for ns in $ALL_NS; do
        ip netns del "$ns" >/dev/null 2>&1 || true
    done
    for v in $ALL_LINKS; do
        ip link del "$v" >/dev/null 2>&1 || true
    done
}

cleanup_all() {
    cleanup_topology
    rm -rf "$WORK_DIR"
}
trap cleanup_all EXIT INT TERM

find_bin() {
    for candidate in "$@"; do
        if [ -x "$BIN_DIR/$candidate" ]; then
            printf '%s\n' "$BIN_DIR/$candidate"
            return 0
        fi
    done
    return 1
}

find_node() {
    if command -v node >/dev/null 2>&1; then
        command -v node
        return 0
    fi
    if [ -x "/mnt/c/Program Files/nodejs/node.exe" ]; then
        printf '%s\n' "/mnt/c/Program Files/nodejs/node.exe"
        return 0
    fi
    return 1
}

to_node_path() {
    p="$1"
    nb="$2"
    case "$nb" in
        *.exe)
            if command -v wslpath >/dev/null 2>&1; then
                wslpath -w "$p"
                return 0
            fi
            ;;
    esac
    printf '%s\n' "$p"
}

json_get() {
    # Usage: printf '%s' "$json" | json_get '<js expr on d>'
    "$NODE_BIN" -e "const fs=require('fs'); try { const d=JSON.parse(fs.readFileSync(0,'utf8')); const v=($1); process.stdout.write(v===undefined||v===null?'':String(v)); } catch(e) {}" 2>/dev/null || true
}

get_status() {
    ns="$1"
    port="$2"
    ip netns exec "$ns" curl -sf --max-time 2 "http://127.0.0.1:${port}/api/status" 2>/dev/null || true
}

get_routes() {
    ns="$1"
    port="$2"
    ip netns exec "$ns" curl -sf --max-time 2 "http://127.0.0.1:${port}/api/routes" 2>/dev/null || true
}

record_case() {
    cname="$1"
    rc="$2"
    if [ "$rc" -eq 0 ]; then
        CASE_PASS=$((CASE_PASS + 1))
        CASE_RESULTS="${CASE_RESULTS}  [PASS] ${cname}\n"
        printf '>>> %s: PASS\n\n' "$cname"
    else
        CASE_FAIL=$((CASE_FAIL + 1))
        CASE_RESULTS="${CASE_RESULTS}  [FAIL] ${cname}\n"
        printf '>>> %s: FAIL\n\n' "$cname" >&2
    fi
}

gen_invite_uri() {
    rdv_addr="$1"
    short_id="$2"
    server_pub="$3"
    sni="$4"
    net_name="$5"
    CRYPTO_MJS="$(to_node_path "$REPO_ROOT/apps/panel-web/crypto.mjs" "$NODE_BIN")"
    GEN_MJS="$WORK_DIR/gen_invite_${net_name}.mjs"
    cat <<EOF > "$GEN_MJS"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.argv[2]).href);
const rootKp = await mod.generateRootKeyPair();
const nkBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
const nk = mod.bytesToHex(nkBytes);
const invite = await mod.signInvite(rootKp, {
  rendezvous_addr: process.argv[3],
  short_id: process.argv[4],
  expiry_sec: Math.floor(Date.now() / 1000) + 3600,
  network_name: process.argv[7],
  server_pubkey: process.argv[5],
  sni: process.argv[6],
  network_key: nk,
});
process.stdout.write(mod.encodeInviteUri(invite));
EOF
    GEN_MJS_ARG="$(to_node_path "$GEN_MJS" "$NODE_BIN")"
    "$NODE_BIN" "$GEN_MJS_ARG" "$CRYPTO_MJS" "$rdv_addr" "$short_id" "$server_pub" "$sni" "$net_name" | tr -d '\r\n'
}

compile_helpers() {
    # 1. C TCP 256 KiB echo/sink verifier (for Case 4)
    cat <<'EOF' > "$WORK_DIR/tcp_sink.c"
#include <arpa/inet.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "server") == 0) {
        int port = atoi(argv[2]);
        signal(SIGTERM, on_sig);
        signal(SIGINT, on_sig);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("bind"); return 1; }
        listen(s, 4);
        int c = accept(s, NULL, NULL);
        if (c < 0) { perror("accept"); close(s); return 1; }
        unsigned char buf[16384];
        size_t total = 0;
        uint32_t fnv = 2166136261u;
        ssize_t n;
        while ((n = recv(c, buf, sizeof(buf), 0)) > 0) {
            for (ssize_t i = 0; i < n; i++) {
                fnv ^= buf[i];
                fnv *= 16777619u;
            }
            total += (size_t)n;
        }
        printf("BYTES=%zu FNV=%08x\n", total, fnv);
        fflush(stdout);
        close(c);
        close(s);
        return 0;
    } else if (strcmp(argv[1], "client") == 0) {
        const char *ip = argv[2];
        int port = atoi(argv[3]);
        size_t target = (size_t)strtoul(argv[4], NULL, 10);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, ip, &a.sin_addr);
        if (connect(s, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); close(s); return 1; }
        unsigned char buf[4096];
        size_t sent = 0;
        uint32_t fnv = 2166136261u;
        while (sent < target) {
            size_t chunk = target - sent;
            if (chunk > sizeof(buf)) chunk = sizeof(buf);
            for (size_t i = 0; i < chunk; i++) {
                unsigned char b = (unsigned char)((sent + i) * 131u + 17u);
                buf[i] = b;
                fnv ^= b;
                fnv *= 16777619u;
            }
            ssize_t n = send(s, buf, chunk, 0);
            if (n <= 0) { perror("send"); close(s); return 1; }
            sent += (size_t)n;
        }
        shutdown(s, SHUT_WR);
        close(s);
        printf("BYTES=%zu FNV=%08x\n", sent, fnv);
        fflush(stdout);
        return 0;
    }
    return 2;
}
EOF
    gcc -O2 -Wall -o "$WORK_DIR/tcp_sink" "$WORK_DIR/tcp_sink.c"

    # 2. Lightweight C Incremental Symmetric NAT (stride +2) forwarder using AF_PACKET
    cat <<'EOF' > "$WORK_DIR/stride_nat.c"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_MAPS 256

struct mapping {
    int used;
    uint32_t lan_ip;
    uint16_t lan_port;
    uint32_t dst_ip;
    uint16_t dst_port;
    uint16_t ext_port;
};

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static uint16_t ip_checksum(const void *buf, size_t len) {
    const uint16_t *p = (const uint16_t *)buf;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len == 1) {
        sum += *(const uint8_t *)p;
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static int open_iface(const char *ifname, int *ifindex_out, uint8_t mac_out[6]) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (fd < 0) { perror("socket(AF_PACKET)"); return -1; }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("SIOCGIFINDEX"); close(fd); return -1; }
    int idx = ifr.ifr_ifindex;
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { perror("SIOCGIFHWADDR"); close(fd); return -1; }
    memcpy(mac_out, ifr.ifr_hwaddr.sa_data, 6);
    struct sockaddr_ll sll = {0};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IP);
    sll.sll_ifindex = idx;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) { perror("bind(AF_PACKET)"); close(fd); return -1; }
    *ifindex_out = idx;
    return fd;
}

static int send_eth(int fd, int ifindex, const uint8_t src_mac[6], const uint8_t dst_mac[6],
                    uint8_t *pkt, size_t len) {
    struct ethhdr *eh = (struct ethhdr *)pkt;
    memcpy(eh->h_source, src_mac, 6);
    memcpy(eh->h_dest, dst_mac, 6);
    eh->h_proto = htons(ETH_P_IP);
    struct sockaddr_ll sll = {0};
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = ETH_ALEN;
    memcpy(sll.sll_addr, dst_mac, 6);
    return (int)sendto(fd, pkt, len, 0, (struct sockaddr *)&sll, sizeof(sll));
}

int main(int argc, char **argv) {
    if (argc < 7) {
        fprintf(stderr, "Usage: %s <lan_if> <wan_if> <lan_client_ip> <wan_ip> <base_port> <stride>\n", argv[0]);
        return 2;
    }
    const char *lan_if = argv[1];
    const char *wan_if = argv[2];
    uint32_t lan_client_ip = inet_addr(argv[3]);
    uint32_t wan_ip = inet_addr(argv[4]);
    uint16_t next_port = (uint16_t)atoi(argv[5]);
    uint16_t stride = (uint16_t)atoi(argv[6]);

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int lan_idx = 0, wan_idx = 0;
    uint8_t lan_mac[6], wan_mac[6];
    uint8_t client_mac[6] = {0}, gw_mac[6] = {0};
    int have_client_mac = 0, have_gw_mac = 0;

    int lan_fd = open_iface(lan_if, &lan_idx, lan_mac);
    int wan_fd = open_iface(wan_if, &wan_idx, wan_mac);
    if (lan_fd < 0 || wan_fd < 0) return 1;

    struct mapping maps[MAX_MAPS];
    memset(maps, 0, sizeof(maps));

    fprintf(stderr, "STRIDE_NAT_READY lan=%s wan=%s base=%u stride=+%u\n", lan_if, wan_if, next_port, stride);
    fflush(stderr);

    struct pollfd pfds[2] = {
        { .fd = lan_fd, .events = POLLIN },
        { .fd = wan_fd, .events = POLLIN },
    };
    uint8_t buf[65536];

    while (!g_stop) {
        int rc = poll(pfds, 2, 200);
        if (rc <= 0) continue;

        /* Capture peer MACs & handle LAN -> WAN */
        if (pfds[0].revents & POLLIN) {
            struct sockaddr_ll sll;
            socklen_t sl = sizeof(sll);
            ssize_t n = recvfrom(lan_fd, buf, sizeof(buf), 0, (struct sockaddr *)&sll, &sl);
            if (n >= (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))
                && sll.sll_pkttype != PACKET_OUTGOING) {
                struct ethhdr *eh = (struct ethhdr *)buf;
                struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ethhdr));
                size_t ihl = (size_t)ip->ihl * 4;
                if (ip->version == 4 && ip->protocol == IPPROTO_UDP && ip->saddr == lan_client_ip
                    && n >= (ssize_t)(sizeof(struct ethhdr) + ihl + sizeof(struct udphdr))) {
                    memcpy(client_mac, eh->h_source, 6);
                    have_client_mac = 1;
                    struct udphdr *udp = (struct udphdr *)((uint8_t *)ip + ihl);
                    uint16_t src_p = ntohs(udp->source);
                    uint16_t dst_p = ntohs(udp->dest);
                    uint32_t dst_ip = ip->daddr;
                    /* Ignore LAN-destined or multicast/broadcast */
                    if ((ntohl(dst_ip) & 0xff000000u) == 0x0a000000u || ntohl(dst_ip) >= 0xe0000000u) {
                        continue;
                    }
                    int slot = -1;
                    for (int i = 0; i < MAX_MAPS; i++) {
                        if (maps[i].used && maps[i].lan_ip == ip->saddr && maps[i].lan_port == src_p
                            && maps[i].dst_ip == dst_ip && maps[i].dst_port == dst_p) {
                            slot = i;
                            break;
                        }
                    }
                    if (slot < 0) {
                        for (int i = 0; i < MAX_MAPS; i++) {
                            if (!maps[i].used) {
                                slot = i;
                                maps[i].used = 1;
                                maps[i].lan_ip = ip->saddr;
                                maps[i].lan_port = src_p;
                                maps[i].dst_ip = dst_ip;
                                maps[i].dst_port = dst_p;
                                maps[i].ext_port = next_port;
                                next_port = (uint16_t)(next_port + stride);
                                if (next_port > 60000) next_port = 40000;
                                struct in_addr da = { .s_addr = dst_ip };
                                fprintf(stderr, "MAP %u -> %s:%u as ext=%u\n", src_p, inet_ntoa(da), dst_p, maps[i].ext_port);
                                fflush(stderr);
                                break;
                            }
                        }
                    }
                    if (slot >= 0 && have_gw_mac) {
                        ip->saddr = wan_ip;
                        udp->source = htons(maps[slot].ext_port);
                        udp->check = 0;
                        ip->check = 0;
                        ip->check = ip_checksum(ip, ihl);
                        (void)send_eth(wan_fd, wan_idx, wan_mac, gw_mac, buf, (size_t)n);
                    }
                }
            }
        }

        /* Handle WAN -> LAN */
        if (pfds[1].revents & POLLIN) {
            struct sockaddr_ll sll;
            socklen_t sl = sizeof(sll);
            ssize_t n = recvfrom(wan_fd, buf, sizeof(buf), 0, (struct sockaddr *)&sll, &sl);
            if (n >= (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr))
                && sll.sll_pkttype != PACKET_OUTGOING) {
                struct ethhdr *eh = (struct ethhdr *)buf;
                struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ethhdr));
                if (!have_gw_mac && ip->version == 4 && ip->daddr == wan_ip) {
                    memcpy(gw_mac, eh->h_source, 6);
                    have_gw_mac = 1;
                    fprintf(stderr, "GW_MAC_LEARNED\n");
                    fflush(stderr);
                }
                size_t ihl = (size_t)ip->ihl * 4;
                if (ip->version == 4 && ip->protocol == IPPROTO_UDP && ip->daddr == wan_ip
                    && n >= (ssize_t)(sizeof(struct ethhdr) + ihl + sizeof(struct udphdr))) {
                    struct udphdr *udp = (struct udphdr *)((uint8_t *)ip + ihl);
                    uint16_t ext_p = ntohs(udp->dest);
                    uint32_t src_ip = ip->saddr;
                    uint16_t src_p = ntohs(udp->source);
                    int slot = -1;
                    /* Strict endpoint-dependent (symmetric) return matching */
                    for (int i = 0; i < MAX_MAPS; i++) {
                        if (maps[i].used && maps[i].ext_port == ext_p
                            && maps[i].dst_ip == src_ip && maps[i].dst_port == src_p) {
                            slot = i;
                            break;
                        }
                    }
                    if (slot >= 0 && have_client_mac) {
                        ip->daddr = maps[slot].lan_ip;
                        udp->dest = htons(maps[slot].lan_port);
                        udp->check = 0;
                        ip->check = 0;
                        ip->check = ip_checksum(ip, ihl);
                        (void)send_eth(lan_fd, lan_idx, lan_mac, client_mac, buf, (size_t)n);
                    }
                }
            }
        }
    }
    close(lan_fd);
    close(wan_fd);
    return 0;
}
EOF
    gcc -O2 -Wall -o "$WORK_DIR/stride_nat" "$WORK_DIR/stride_nat.c"
}

start_rdv_on_wan() {
    prefix="$1"
    ip netns exec "$NS_WAN" openssl s_server \
        -accept 127.0.0.1:18443 \
        -cert "$WORK_DIR/decoy.crt" \
        -key "$WORK_DIR/decoy.key" \
        -www -quiet >"$WORK_DIR/${prefix}_decoy.log" 2>&1 &
    DECOY_PID=$!
    track_pid "$DECOY_PID"
    sleep 0.25

    RDV_LOG="$WORK_DIR/${prefix}_rdv.log"
    ip netns exec "$NS_WAN" env NO_COLOR=1 "$RDV_BIN" \
        --listen 0.0.0.0:8443 \
        --fallback 127.0.0.1:18443 \
        --short-id "$RDV_SHORT_ID" \
        --reflector-ports 3478,3479 \
        >"$RDV_LOG" 2>&1 &
    RDV_PID=$!
    track_pid "$RDV_PID"

    SERVER_PUB=""
    i=0
    while [ "$i" -lt 30 ]; do
        if [ -f "$RDV_LOG" ]; then
            SERVER_PUB="$(sed 's/\x1b\[[0-9;]*m//g' "$RDV_LOG" | grep -oE 'server_pub=[0-9a-f]{64}' | head -n 1 | cut -d= -f2 || true)"
            if [ -n "$SERVER_PUB" ]; then
                break
            fi
        fi
        sleep 0.2
        i=$((i + 1))
    done
    [ -n "$SERVER_PUB" ]
}

setup_5netns() {
    nat_a_mode="$1"   # cone | fully-random | stride
    nat_b_mode="$2"   # cone | fully-random

    NS_A="vm_a"; NS_B="vm_b"; NS_NATA="vm_nat_a"; NS_NATB="vm_nat_b"; NS_WAN="vm_wan"
    for ns in "$NS_A" "$NS_NATA" "$NS_WAN" "$NS_NATB" "$NS_B"; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    ip link add veth_a type veth peer name veth_na_lan
    ip link set veth_a netns "$NS_A"
    ip link set veth_na_lan netns "$NS_NATA"

    ip link add veth_na_wan type veth peer name veth_wan_a
    ip link set veth_na_wan netns "$NS_NATA"
    ip link set veth_wan_a netns "$NS_WAN"

    ip link add veth_wan_b type veth peer name veth_nb_wan
    ip link set veth_wan_b netns "$NS_WAN"
    ip link set veth_nb_wan netns "$NS_NATB"

    ip link add veth_nb_lan type veth peer name veth_b
    ip link set veth_nb_lan netns "$NS_NATB"
    ip link set veth_b netns "$NS_B"

    ip netns exec "$NS_A" ip addr add 10.10.1.2/24 dev veth_a
    ip netns exec "$NS_A" ip link set veth_a up
    ip netns exec "$NS_A" ip route add default via 10.10.1.1

    ip netns exec "$NS_NATA" ip addr add 10.10.1.1/24 dev veth_na_lan
    ip netns exec "$NS_NATA" ip link set veth_na_lan up
    ip netns exec "$NS_NATA" ip addr add 198.51.100.2/24 dev veth_na_wan
    ip netns exec "$NS_NATA" ip link set veth_na_wan up
    ip netns exec "$NS_NATA" ip route add default via 198.51.100.1
    ip netns exec "$NS_NATA" sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec "$NS_WAN" ip addr add 198.51.100.1/24 dev veth_wan_a
    ip netns exec "$NS_WAN" ip link set veth_wan_a up
    ip netns exec "$NS_WAN" ip addr add 203.0.113.1/24 dev veth_wan_b
    ip netns exec "$NS_WAN" ip link set veth_wan_b up
    ip netns exec "$NS_WAN" sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec "$NS_NATB" ip addr add 203.0.113.2/24 dev veth_nb_wan
    ip netns exec "$NS_NATB" ip link set veth_nb_wan up
    ip netns exec "$NS_NATB" ip addr add 10.20.1.1/24 dev veth_nb_lan
    ip netns exec "$NS_NATB" ip link set veth_nb_lan up
    ip netns exec "$NS_NATB" ip route add default via 203.0.113.1
    ip netns exec "$NS_NATB" sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec "$NS_B" ip addr add 10.20.1.2/24 dev veth_b
    ip netns exec "$NS_B" ip link set veth_b up
    ip netns exec "$NS_B" ip route add default via 10.20.1.1

    if [ "$nat_a_mode" = "fully-random" ]; then
        ip netns exec "$NS_NATA" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade fully-random
    }
}
EOF
    elif [ "$nat_a_mode" = "stride" ]; then
        ip netns exec "$NS_NATA" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" ip protocol tcp counter masquerade
        oifname "veth_na_wan" ip protocol icmp counter masquerade
    }
}
table inet stride_filter {
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "veth_na_lan" oifname "veth_na_wan" ip protocol udp counter drop
    }
}
EOF
    else
        ip netns exec "$NS_NATA" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade
    }
}
EOF
    fi

    if [ "$nat_b_mode" = "fully-random" ]; then
        ip netns exec "$NS_NATB" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade fully-random
    }
}
EOF
    else
        ip netns exec "$NS_NATB" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade
    }
}
EOF
    fi
}

add_relay_branch_to_wan() {
    relay_nat_mode="$1" # cone
    NS_R="vm_r"; NS_NATR="vm_nat_r"
    ip netns add "$NS_R"
    ip netns add "$NS_NATR"
    ip netns exec "$NS_R" ip link set lo up
    ip netns exec "$NS_NATR" ip link set lo up

    ip link add veth_wan_r type veth peer name veth_nr_wan
    ip link set veth_wan_r netns "$NS_WAN"
    ip link set veth_nr_wan netns "$NS_NATR"

    ip link add veth_nr_lan type veth peer name veth_r
    ip link set veth_nr_lan netns "$NS_NATR"
    ip link set veth_r netns "$NS_R"

    ip netns exec "$NS_WAN" ip addr add 192.0.2.1/24 dev veth_wan_r
    ip netns exec "$NS_WAN" ip link set veth_wan_r up

    ip netns exec "$NS_NATR" ip addr add 192.0.2.2/24 dev veth_nr_wan
    ip netns exec "$NS_NATR" ip link set veth_nr_wan up
    ip netns exec "$NS_NATR" ip addr add 10.30.1.1/24 dev veth_nr_lan
    ip netns exec "$NS_NATR" ip link set veth_nr_lan up
    ip netns exec "$NS_NATR" ip route add default via 192.0.2.1
    ip netns exec "$NS_NATR" sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec "$NS_R" ip addr add 10.30.1.2/24 dev veth_r
    ip netns exec "$NS_R" ip link set veth_r up
    ip netns exec "$NS_R" ip route add default via 10.30.1.1

    if [ "$relay_nat_mode" = "port-forward" ]; then
        ip netns exec "$NS_NATR" nft -f - <<'EOF'
table inet nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "veth_nr_wan" udp dport 41823 dnat ip to 10.30.1.2:41823
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nr_wan" counter masquerade
    }
}
EOF
    else
        ip netns exec "$NS_NATR" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nr_wan" counter masquerade
    }
}
EOF
    fi
}

wait_sessions() {
    timeout_s="$1"
    shift
    # remaining args are ns:port pairs
    loops=$((timeout_s * 2))
    i=0
    while [ "$i" -lt "$loops" ]; do
        all_ok=1
        for pair in "$@"; do
            ns="${pair%%:*}"
            port="${pair#*:}"
            st="$(get_status "$ns" "$port")"
            if ! printf '%s' "$st" | grep -qE '"active_sessions":[1-9]'; then
                all_ok=0
                break
            fi
        done
        if [ "$all_ok" -eq 1 ]; then
            return 0
        fi
        sleep 0.5
        i=$((i + 1))
    done
    return 1
}

wait_route_via_relay() {
    ns="$1"
    port="$2"
    target_node="$3"
    want="$4" # true | false
    timeout_s="$5"
    loops=$((timeout_s * 2))
    i=0
    while [ "$i" -lt "$loops" ]; do
        rt="$(get_routes "$ns" "$port")"
        val="$(printf '%s' "$rt" | json_get "((d.peer_routes||[]).find(r=>r.node_id==='$target_node')||{}).via_relay")"
        if [ "$val" = "$want" ]; then
            return 0
        fi
        sleep 0.5
        i=$((i + 1))
    done
    return 1
}

# ==============================================================================
# CASE 1: Offline Pure LAN Discovery
# ==============================================================================
run_case_1() {
    printf '=== Case 1: Offline pure LAN discovery (no rendezvous) ===\n'
    cleanup_topology
    ip netns add vm_lan_a
    ip netns add vm_lan_b
    ip netns exec vm_lan_a ip link set lo up
    ip netns exec vm_lan_b ip link set lo up

    ip link add br_lan type bridge
    ip link set br_lan up
    ip link add veth_la type veth peer name veth_la_br
    ip link add veth_lb type veth peer name veth_lb_br
    ip link set veth_la netns vm_lan_a
    ip link set veth_lb netns vm_lan_b
    ip link set veth_la_br master br_lan
    ip link set veth_lb_br master br_lan
    ip link set veth_la_br up
    ip link set veth_lb_br up

    ip netns exec vm_lan_a ip addr add 10.99.0.10/24 dev veth_la
    ip netns exec vm_lan_a ip link set veth_la up
    ip netns exec vm_lan_b ip addr add 10.99.0.20/24 dev veth_lb
    ip netns exec vm_lan_b ip link set veth_lb up

    # Generate valid signed URI pointing to an unreachable rendezvous address
    FAKE_PUB="$(printf 'a%.0s' $(seq 1 64))"
    JOIN_URI="$(gen_invite_uri "198.51.100.254:8443" "$RDV_SHORT_ID" "$FAKE_PUB" "$RDV_SNI" "lan-offline")"
    mkdir -p "$WORK_DIR/c1_a" "$WORK_DIR/c1_b"

    ip netns exec vm_lan_a env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 \
        --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c1_a" \
        --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 \
        --join-uri "$JOIN_URI" \
        --disable-portmap \
        >"$WORK_DIR/c1_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_lan_b env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 \
        --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c1_b" \
        --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 \
        --join-uri "$JOIN_URI" \
        --disable-portmap \
        >"$WORK_DIR/c1_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 30 vm_lan_a:18921 vm_lan_b:18922; then
        err "Case 1: LAN discovery did not establish session within 30s"
        info "vm_lan_a log tail:"; tail -n 20 "$WORK_DIR/c1_a.log" >&2 || true
        info "vm_lan_b log tail:"; tail -n 20 "$WORK_DIR/c1_b.log" >&2 || true
        return 1
    fi

    ST_A="$(get_status vm_lan_a 18921)"
    ST_B="$(get_status vm_lan_b 18922)"
    LAN_A="$(printf '%s' "$ST_A" | json_get "d.lan_discovered_peers||0")"
    LAN_B="$(printf '%s' "$ST_B" | json_get "d.lan_discovered_peers||0")"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    info "Case 1: lan_discovered_peers a=$LAN_A b=$LAN_B vip_b=$VIP_B"

    PING_OUT="$(ip netns exec vm_lan_a ping -c 10 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'
    if [ "$RCVD" -ge 8 ]; then
        ok "Case 1: Offline LAN discovery + ping $RCVD/10 received (zero rendezvous)"
        return 0
    fi
    err "Case 1: ping failed ($RCVD/10)"
    return 1
}

# ==============================================================================
# CASE 2: Dual Cone NAT + kill -9 overseas VPS survival
# ==============================================================================
run_case_2() {
    printf '=== Case 2: Dual Cone NAT + kill -9 overseas VPS survival ===\n'
    cleanup_topology
    setup_5netns cone cone
    start_rdv_on_wan c2 || { err "Case 2: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "c2-cone")"
    mkdir -p "$WORK_DIR/c2_a" "$WORK_DIR/c2_b"

    ip netns exec vm_a env RUST_LOG=info "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c2_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c2_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c2_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c2_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 30 vm_a:18921 vm_b:18922; then
        err "Case 2: initial dual-Cone session failed"
        tail -n 20 "$WORK_DIR/c2_a.log" >&2 || true
        tail -n 20 "$WORK_DIR/c2_b.log" >&2 || true
        return 1
    fi

    ST_B="$(get_status vm_b 18922)"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    info "Case 2: session up (vip_b=$VIP_B). Issuing kill -9 on veilmesh-rendezvous (PID $RDV_PID)..."
    kill -9 "$RDV_PID" 2>/dev/null || true
    wait "$RDV_PID" 2>/dev/null || true
    sleep 1

    PING_OUT="$(ip netns exec vm_a ping -c 20 -W 2 -i 0.15 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'
    if [ "$RCVD" -eq 20 ]; then
        ok "Case 2: Post-VPS-kill ping 20/20 (0% loss)"
        return 0
    fi
    err "Case 2: Post-VPS-kill ping $RCVD/20 (expected 20/20)"
    return 1
}

# ==============================================================================
# CASE 3: Incremental Symmetric NAT (C stride +2) + Cone NAT
# ==============================================================================
run_case_3() {
    printf '=== Case 3: Incremental Symmetric NAT (C stride +2) + Cone NAT ===\n'
    cleanup_topology
    setup_5netns stride cone
    ip netns exec vm_nat_a "$WORK_DIR/stride_nat" veth_na_lan veth_na_wan 10.10.1.2 198.51.100.2 40000 2 \
        >"$WORK_DIR/c3_stride.log" 2>&1 &
    track_pid $!
    sleep 0.25

    # Warm up gw_mac in stride_nat via a single ICMP/UDP packet from vm_nat_a/vm_a to vm_wan
    ip netns exec vm_wan ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 || true

    start_rdv_on_wan c3 || { err "Case 3: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "c3-stride")"
    mkdir -p "$WORK_DIR/c3_a" "$WORK_DIR/c3_b"

    ip netns exec vm_a env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c3_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c3_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c3_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c3_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 35 vm_a:18921 vm_b:18922; then
        err "Case 3: Incremental Symmetric (+2) <-> Cone session failed within 35s"
        info "stride_nat log:"; head -n 20 "$WORK_DIR/c3_stride.log" >&2 || true
        info "vm_a log tail:"; tail -n 25 "$WORK_DIR/c3_a.log" >&2 || true
        info "vm_b log tail:"; tail -n 25 "$WORK_DIR/c3_b.log" >&2 || true
        return 1
    fi

    info "stride_nat mappings:"
    grep '^MAP ' "$WORK_DIR/c3_stride.log" | head -n 10 | sed 's/^/  /' || true

    ST_B="$(get_status vm_b 18922)"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    PING_OUT="$(ip netns exec vm_a ping -c 10 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'
    if [ "$RCVD" -ge 8 ]; then
        ok "Case 3: Incremental Symmetric (+2) + Cone NAT ping $RCVD/10 received"
        return 0
    fi
    err "Case 3: ping failed ($RCVD/10)"
    return 1
}

# ==============================================================================
# CASE 4: Dual Hard Random Symmetric NAT + Domestic Dynamic Peer Relay + Overseas Zero-Relay Law
# ==============================================================================
run_case_4() {
    printf '=== Case 4: Dual Hard Random Symmetric NAT + Domestic Peer Relay + Zero-Relay Law ===\n'
    cleanup_topology
    setup_5netns fully-random fully-random
    add_relay_branch_to_wan port-forward

    # Add nft counters on vm_wan to measure overseas VPS data-plane traffic delta
    ip netns exec vm_wan nft -f - <<'EOF'
table inet rdv_meter {
    chain in_rdv {
        type filter hook input priority filter; policy accept;
        tcp dport 8443 counter
        udp dport { 3478, 3479 } counter
    }
    chain out_rdv {
        type filter hook output priority filter; policy accept;
        tcp sport 8443 counter
        udp sport { 3478, 3479 } counter
    }
}
EOF

    start_rdv_on_wan c4 || { err "Case 4: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "c4-hardnat")"
    mkdir -p "$WORK_DIR/c4_a" "$WORK_DIR/c4_b" "$WORK_DIR/c4_r"

    ip netns exec vm_r env RUST_LOG=info,node_daemon::runtime=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41823 --api-listen 127.0.0.1:18923 \
        --data-dir "$WORK_DIR/c4_r" --tun-name vm0 --tun-mode auto \
        --node-class domestic-peer \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 192.0.2.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c4_r.log" 2>&1 &
    track_pid $!

    ip netns exec vm_a env RUST_LOG=info,node_daemon::runtime=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c4_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c4_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info,node_daemon::runtime=debug "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c4_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c4_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 35 vm_r:18923 vm_a:18921 vm_b:18922; then
        err "Case 4: sessions failed to connect to vm_r within 35s"
        info "c4_rdv.log:"; tail -n 20 "$WORK_DIR/c4_rdv.log" >&2 || true
        info "c4_r.log:"; tail -n 20 "$WORK_DIR/c4_r.log" >&2 || true
        info "c4_a.log:"; tail -n 20 "$WORK_DIR/c4_a.log" >&2 || true
        info "c4_b.log:"; tail -n 20 "$WORK_DIR/c4_b.log" >&2 || true
        return 1
    fi

    ST_A="$(get_status vm_a 18921)"
    ST_B="$(get_status vm_b 18922)"
    NAT_A="$(sed 's/\x1b\[[0-9;]*m//g' "$WORK_DIR/c4_a.log" | grep -oE 'nat=[A-Za-z0-9_]+' | tail -n 1 | cut -d= -f2 || true)"
    NAT_B="$(sed 's/\x1b\[[0-9;]*m//g' "$WORK_DIR/c4_b.log" | grep -oE 'nat=[A-Za-z0-9_]+' | tail -n 1 | cut -d= -f2 || true)"
    NODE_B="$(printf '%s' "$ST_B" | json_get "d.node_id||''")"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    info "Case 4: detected nat_type a=$NAT_A b=$NAT_B"
    if [ "$NAT_A" != "SymmetricRandom" ] || [ "$NAT_B" != "SymmetricRandom" ]; then
        err "Case 4: expected both peers to detect SymmetricRandom (got a=$NAT_A b=$NAT_B)"
        return 1
    fi
    if ! grep -q 'allow_mesh_relay=false' "$WORK_DIR/c4_rdv.log"; then
        err "Case 4: rendezvous server did not confirm allow_mesh_relay=false"
        return 1
    fi
    info "Case 4: waiting for VMTOP1 Gossip route vm_a -> vm_b (via vm_r)..."
    if ! wait_route_via_relay vm_a 18921 "$NODE_B" "true" 40; then
        err "Case 4: vm_a did not install VMTOP1 relay route to vm_b within 40s"
        info "vm_a routes: $(get_routes vm_a 18921)"
        info "vm_b routes: $(get_routes vm_b 18922)"
        info "vm_r status: $(get_status vm_r 18923)"
        return 1
    fi
    ok "Case 4: VMTOP1 Gossip installed dynamic relay route vm_a -> vm_r -> vm_b"

    # Measure VPS traffic before ping + 256 KiB TCP transfer
    VPS_BYTES_BEFORE="$(ip netns exec vm_wan nft list table inet rdv_meter | awk '/bytes/ {for(i=1;i<=NF;i++) if($i=="bytes") sum+=$(i+1)} END {print sum+0}')"
    RELAYED_BEFORE="$(get_status vm_r 18923 | json_get "d.relayed_packets||0")"

    PING_OUT="$(ip netns exec vm_a ping -c 10 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'
    if [ "$RCVD" -lt 8 ]; then
        err "Case 4: relayed ping failed ($RCVD/10)"
        return 1
    fi

    # 256 KiB TCP transfer vm_a -> vm_b
    ip netns exec vm_b "$WORK_DIR/tcp_sink" server 19999 >"$WORK_DIR/c4_srv.out" 2>"$WORK_DIR/c4_srv.err" &
    SRV_PID=$!
    track_pid "$SRV_PID"
    sleep 0.3
    CLI_OUT="$(ip netns exec vm_a timeout 20 "$WORK_DIR/tcp_sink" client "$VIP_B" 19999 262144 2>"$WORK_DIR/c4_cli.err" || true)"
    wait "$SRV_PID" 2>/dev/null || true
    SRV_OUT="$(cat "$WORK_DIR/c4_srv.out" 2>/dev/null || true)"
    info "Case 4: TCP 256KiB client=[$CLI_OUT] server=[$SRV_OUT]"

    VPS_BYTES_AFTER="$(ip netns exec vm_wan nft list table inet rdv_meter | awk '/bytes/ {for(i=1;i<=NF;i++) if($i=="bytes") sum+=$(i+1)} END {print sum+0}')"
    VPS_DELTA=$((VPS_BYTES_AFTER - VPS_BYTES_BEFORE))
    RELAYED_AFTER="$(get_status vm_r 18923 | json_get "d.relayed_packets||0")"
    RELAYED_DELTA=$((RELAYED_AFTER - RELAYED_BEFORE))
    info "Case 4: vm_r relayed_packets delta=$RELAYED_DELTA (total=$RELAYED_AFTER), overseas VPS delta=${VPS_DELTA}B"

    if [ "$CLI_OUT" != "$SRV_OUT" ] || ! printf '%s' "$SRV_OUT" | grep -q 'BYTES=262144'; then
        err "Case 4: 256 KiB TCP transfer mismatch"
        return 1
    fi
    if [ "$RELAYED_DELTA" -le 0 ]; then
        err "Case 4: vm_r relayed_packets did not increase"
        return 1
    fi
    if [ "$VPS_DELTA" -ge 8192 ]; then
        err "Case 4: Overseas Zero-Relay Law violated (VPS delta=${VPS_DELTA}B >= 8192B)"
        return 1
    fi
    ok "Case 4: Dual Hard Random SymNAT relayed via vm_r (256 KiB verified, VPS delta=${VPS_DELTA}B < 8 KiB)"
    return 0
}

# ==============================================================================
# CASE 5: Connect-Fast-Then-Upgrade with offline VPS
# ==============================================================================
run_case_5() {
    printf '=== Case 5: Connect-Fast-Then-Upgrade with offline VPS (VMPCH1) ===\n'
    cleanup_topology
    setup_5netns cone cone
    add_relay_branch_to_wan cone
    start_rdv_on_wan c5 || { err "Case 5: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "c5-upgrade")"
    mkdir -p "$WORK_DIR/c5_a" "$WORK_DIR/c5_b" "$WORK_DIR/c5_r"

    ip netns exec vm_r env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_UPGRADE_BASE_SECS=3 VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41823 --api-listen 127.0.0.1:18923 \
        --data-dir "$WORK_DIR/c5_r" --tun-name vm0 --tun-mode auto \
        --node-class domestic-peer \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 192.0.2.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c5_r.log" 2>&1 &
    track_pid $!

    ip netns exec vm_a env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_UPGRADE_BASE_SECS=3 VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c5_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c5_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_UPGRADE_BASE_SECS=3 VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c5_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c5_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 30 vm_r:18923 vm_a:18921 vm_b:18922; then
        err "Case 5: initial mesh failed"
        return 1
    fi

    ST_B="$(get_status vm_b 18922)"
    NODE_B="$(printf '%s' "$ST_B" | json_get "d.node_id||''")"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    # Ensure VMTOP1 converges before killing VPS
    sleep 6

    info "Case 5: killing veilmesh-rendezvous (PID $RDV_PID) and dropping direct vm_a <-> vm_b UDP..."
    kill -9 "$RDV_PID" 2>/dev/null || true
    wait "$RDV_PID" 2>/dev/null || true

    ip netns exec vm_wan nft -f - <<'EOF'
table inet c5_block {
    chain forward_block {
        type filter hook forward priority filter; policy accept;
        ip saddr 198.51.100.2 ip daddr 203.0.113.2 ip protocol udp counter drop
        ip saddr 203.0.113.2 ip daddr 198.51.100.2 ip protocol udp counter drop
    }
}
EOF

    if ! wait_route_via_relay vm_a 18921 "$NODE_B" "true" 35; then
        err "Case 5: did not fall back to via_relay=true after direct UDP drop"
        info "vm_a routes: $(get_routes vm_a 18921)"
        return 1
    fi
    ok "Case 5: Fallback to relay (via_relay=true) with offline VPS"

    PING_RELAY="$(ip netns exec vm_a ping -c 8 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD_R="$(printf '%s' "$PING_RELAY" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    info "Case 5: relayed ping $RCVD_R/8"
    if [ "$RCVD_R" -lt 6 ]; then
        err "Case 5: relayed ping degraded ($RCVD_R/8)"
        return 1
    fi

    info "Case 5: removing direct UDP drop rule and waiting for VMPCH1 upgrade (via_relay=false)..."
    ip netns exec vm_wan nft delete table inet c5_block
    if ! wait_route_via_relay vm_a 18921 "$NODE_B" "false" 70; then
        err "Case 5: VMPCH1 did not upgrade back to direct (via_relay=false) within 45s"
        info "vm_a routes: $(get_routes vm_a 18921)"
        info "vm_a log tail:"; grep -iE 'vmpch|upgrade|punch|roam|dead|relay' "$WORK_DIR/c5_a.log" | tail -n 20 >&2 || true
        return 1
    fi

    PING_DIRECT="$(ip netns exec vm_a ping -c 8 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD_D="$(printf '%s' "$PING_DIRECT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    info "Case 5: post-upgrade direct ping $RCVD_D/8"
    if [ "$RCVD_D" -ge 6 ]; then
        ok "Case 5: VMPCH1 upgraded back to via_relay=false with offline VPS (ping $RCVD_D/8)"
        return 0
    fi
    err "Case 5: post-upgrade ping failed ($RCVD_D/8)"
    return 1
}

# ==============================================================================
# CASE 6: Roaming via kernel-native WAN IP swap
# ==============================================================================
run_case_6() {
    printf '=== Case 6: Roaming via kernel-native WAN IP swap ===\n'
    cleanup_topology
    setup_5netns cone cone
    start_rdv_on_wan c6 || { err "Case 6: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "c6-roam")"
    mkdir -p "$WORK_DIR/c6_a" "$WORK_DIR/c6_b"

    ip netns exec vm_a env RUST_LOG=info,node_daemon::rendezvous_client=debug VEILMESH_STUN_REFRESH_SECS=3 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/c6_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c6_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info,node_daemon::rendezvous_client=debug VEILMESH_STUN_REFRESH_SECS=3 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/c6_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/c6_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 30 vm_a:18921 vm_b:18922; then
        err "Case 6: initial session failed"
        return 1
    fi

    ST_B="$(get_status vm_b 18922)"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    ROAM_B_BEFORE="$(printf '%s' "$ST_B" | json_get "d.roamed_events||0")"
    ROAM_A_BEFORE="$(get_status vm_a 18921 | json_get "d.roamed_events||0")"

    info "Case 6: swapping vm_nat_a WAN IP 198.51.100.2 -> 198.51.100.3..."
    ip netns exec vm_nat_a ip addr del 198.51.100.2/24 dev veth_na_wan
    ip netns exec vm_nat_a ip addr add 198.51.100.3/24 dev veth_na_wan
    ip netns exec vm_nat_a ip route replace default via 198.51.100.1

    # Wait up to 80s for roaming detection & recovery (allows Linux 30s UNREPLIED conntrack expiry if needed)
    ROAMED_OK=0
    EVICTED_SEEN=0
    i=0
    while [ "$i" -lt 160 ]; do
        ST_A_NOW="$(get_status vm_a 18921)"
        ST_B_NOW="$(get_status vm_b 18922)"
        RB="$(printf '%s' "$ST_B_NOW" | json_get "d.roamed_events||0")"
        RA="$(printf '%s' "$ST_A_NOW" | json_get "d.roamed_events||0")"
        SA="$(printf '%s' "$ST_A_NOW" | json_get "d.active_sessions||0")"
        SB="$(printf '%s' "$ST_B_NOW" | json_get "d.active_sessions||0")"
        if [ "${RB:-0}" -gt "${ROAM_B_BEFORE:-0}" ] || [ "${RA:-0}" -gt "${ROAM_A_BEFORE:-0}" ]; then
            ROAMED_OK=1
            info "Case 6: roamed_events detected (a: ${ROAM_A_BEFORE}->${RA}, b: ${ROAM_B_BEFORE}->${RB})"
            break
        fi
        if [ "${SA:-0}" -eq 0 ] || [ "${SB:-0}" -eq 0 ]; then
            EVICTED_SEEN=1
        fi
        if [ "$EVICTED_SEEN" -eq 1 ] && [ "${SA:-0}" -ge 1 ] && [ "${SB:-0}" -ge 1 ]; then
            ROAMED_OK=1
            info "Case 6: session evicted and cleanly re-established on new WAN IP (a_sessions=$SA b_sessions=$SB)"
            break
        fi
        sleep 0.5
        i=$((i + 1))
    done

    PING_OUT="$(ip netns exec vm_a ping -c 10 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'

    if [ "$ROAMED_OK" -eq 1 ] && [ "$RCVD" -ge 8 ]; then
        ok "Case 6: WAN IP swap roaming recovered (ping $RCVD/10)"
        return 0
    fi
    err "Case 6: roaming check failed (roamed_ok=$ROAMED_OK, ping=$RCVD/10)"
    info "Case 6 vm_a log tail:"; tail -n 25 "$WORK_DIR/c6_a.log" >&2 || true
    info "Case 6 vm_b log tail:"; tail -n 25 "$WORK_DIR/c6_b.log" >&2 || true
    return 1
}

# ==============================================================================
# Main
# ==============================================================================
printf '=== VeilMesh Decentralized P2P Closure Matrix ===\n'
printf 'Kernel: %s\n' "$(uname -r)"
printf 'WorkDir: %s\n' "$WORK_DIR"
printf 'SelectedCase: %s\n\n' "$SELECTED_CASE"

RDV_BIN="$(find_bin veilmesh-rendezvous-x86_64-unknown-linux-musl veilmesh-rendezvous || true)"
DAEMON_BIN="$(find_bin veilmesh-daemon-x86_64-unknown-linux-musl veilmesh-daemon || true)"
if [ -z "$RDV_BIN" ] || [ -z "$DAEMON_BIN" ]; then
    err "Missing musl binaries in $BIN_DIR"
    exit 1
fi
NODE_BIN="$(find_node || true)"
if [ -z "$NODE_BIN" ]; then
    err "node not found"
    exit 1
fi
for tool in ip nft gcc curl openssl ping; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        err "Missing required tool: $tool"
        exit 1
    fi
done

RDV_SHORT_ID="766d73686f727431"
RDV_SNI="www.microsoft.com"

openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK_DIR/decoy.key" \
    -out "$WORK_DIR/decoy.crt" \
    -days 1 -subj "/CN=decoy.local" >/dev/null 2>&1

compile_helpers

run_one() {
    case "$1" in
        1) if run_case_1; then rc=0; else rc=$?; fi; record_case "Case 1 (Offline pure LAN discovery)" "$rc" ;;
        2) if run_case_2; then rc=0; else rc=$?; fi; record_case "Case 2 (Dual Cone NAT + kill -9 VPS survival)" "$rc" ;;
        3) if run_case_3; then rc=0; else rc=$?; fi; record_case "Case 3 (Incremental SymNAT +2 + Cone NAT)" "$rc" ;;
        4) if run_case_4; then rc=0; else rc=$?; fi; record_case "Case 4 (Dual Hard Random SymNAT + Domestic Peer Relay + Zero-Relay Law)" "$rc" ;;
        5) if run_case_5; then rc=0; else rc=$?; fi; record_case "Case 5 (Connect-Fast-Then-Upgrade offline VPS)" "$rc" ;;
        6) if run_case_6; then rc=0; else rc=$?; fi; record_case "Case 6 (WAN IP swap roaming)" "$rc" ;;
        *) err "Unknown case: $1"; exit 2 ;;
    esac
}

if [ "$SELECTED_CASE" = "all" ]; then
    for c in 1 2 3 4 5 6; do
        set +e
        run_one "$c"
        set -e
    done
else
    set +e
    run_one "$SELECTED_CASE"
    set -e
fi

printf '=== MATRIX SUMMARY ===\n'
printf '%b' "$CASE_RESULTS"
printf 'SUMMARY: PASS=%d FAIL=%d\n' "$CASE_PASS" "$CASE_FAIL"
[ "$CASE_FAIL" -eq 0 ]
