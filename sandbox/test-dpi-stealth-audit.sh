#!/bin/sh
# VeilMesh Real-Process DPI Stealth & Anti-Probe Audit (WSL2 Debian / Linux)
#
# Tests real static musl `veilmesh-rendezvous` and `veilmesh-daemon` binaries
# inside isolated network namespaces with real AF_PACKET packet capture:
#   a) StealthTLS v2 (TCP:8443) and ObfUDP v2 (UDP != 3478/3479) payloads contain
#      ZERO occurrences of plaintext markers (veilmesh, VMP1, Noise, etc.).
#   b) ObfUDP v2 packet payloads achieve Shannon entropy >= 7.2 bits/byte and
#      exhibit random padding length variance (stdev > 0, multiple distinct sizes).
#   c) Active probes against StealthTLS v2 port (unauthorized HTTPS curl, raw
#      random bytes, legacy TLS 1.2 probe) transparently fall back to the decoy
#      target or silently close with zero VeilMesh signature leakage.
#
# Requirements: root, iproute2, gcc, openssl, curl, node (for InviteUri signing),
#               and static musl binaries in $VEILMESH_BIN_DIR (default /root/veilmesh-dist).
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${VEILMESH_BIN_DIR:-/root/veilmesh-dist}"
WORK_BASE="/root"
WORK_DIR="$(mktemp -d "${WORK_BASE}/vm-dpi-audit.XXXXXX")"

NS_HUB="vm_dpi_hub"
NS_A="vm_dpi_a"
NS_B="vm_dpi_b"

RDV_PID=""
DAEMON_A_PID=""
DAEMON_B_PID=""
DECOY_PID=""
CAP_PID=""

PASS=0
FAIL=0

ok() {
    PASS=$((PASS + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

info() {
    printf '[INFO] %s\n' "$1"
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

cleanup() {
    kill_pid "$CAP_PID"
    kill_pid "$DAEMON_A_PID"
    kill_pid "$DAEMON_B_PID"
    kill_pid "$RDV_PID"
    kill_pid "$DECOY_PID"
    for ns in "$NS_A" "$NS_B" "$NS_HUB"; do
        ip netns del "$ns" >/dev/null 2>&1 || true
    done
    for v in veth_da veth_ha veth_db veth_hb; do
        ip link del "$v" >/dev/null 2>&1 || true
    done
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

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

printf '=== VeilMesh DPI Stealth & Anti-Probe Audit ===\n'
printf 'Kernel: %s\n' "$(uname -r)"
printf 'WorkDir: %s\n' "$WORK_DIR"

RDV_BIN="$(find_bin veilmesh-rendezvous-x86_64-unknown-linux-musl veilmesh-rendezvous || true)"
DAEMON_BIN="$(find_bin veilmesh-daemon-x86_64-unknown-linux-musl veilmesh-daemon || true)"
if [ -z "$RDV_BIN" ] || [ -z "$DAEMON_BIN" ]; then
    fail "Missing musl binaries in $BIN_DIR (RDV='$RDV_BIN', DAEMON='$DAEMON_BIN')"
    exit 1
fi
ok "Located static binaries: $(basename "$RDV_BIN"), $(basename "$DAEMON_BIN")"

for tool in ip gcc openssl curl awk; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        fail "Missing required tool: $tool"
        exit 1
    fi
done

# 1. Compile minimal AF_PACKET sniffer + DPI analyzer (works without tcpdump/python3)
cat <<'EOF' > "$WORK_DIR/dpi_audit.c"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <math.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static const char *NEEDLES[] = {
    "veilmesh",
    "vmp1",
    "noise_ik",
    "noise",
    "stealthtls",
    "obfudp",
    NULL
};

static int find_ci(const uint8_t *buf, size_t len, const char *needle) {
    size_t nlen = strlen(needle);
    if (len < nlen) return 0;
    for (size_t i = 0; i + nlen <= len; i++) {
        size_t j = 0;
        while (j < nlen && tolower(buf[i + j]) == tolower((unsigned char)needle[j])) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <ifname> <out_report> <tcp_rdv_port> [ignore_udp1] [ignore_udp2]\n", argv[0]);
        return 2;
    }
    const char *ifname = argv[1];
    const char *out_path = argv[2];
    int tcp_rdv_port = atoi(argv[3]);
    int ign_u1 = (argc > 4) ? atoi(argv[4]) : 3478;
    int ign_u2 = (argc > 5) ? atoi(argv[5]) : 3479;

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket(AF_PACKET)"); return 1; }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { perror("SIOCGIFINDEX"); close(fd); return 1; }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) { perror("bind"); close(fd); return 1; }

    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint64_t tcp_pkts = 0, tcp_bytes = 0, tcp_hits = 0;
    uint64_t udp_pkts = 0, udp_bytes = 0, udp_hits = 0;
    uint64_t udp_freq[256] = {0};
    uint64_t udp_len_sum = 0;
    double udp_len_sq_sum = 0.0;
    uint16_t udp_len_seen[65536] = {0};
    uint64_t udp_distinct_lens = 0;
    uint64_t udp_min_len = 0, udp_max_len = 0;
    uint64_t stun_pkts = 0;
    char hit_detail[512] = {0};

    uint8_t buf[65536];
    while (!g_stop) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if ((size_t)n < 14 + 20) continue;
        uint16_t eth_type = (uint16_t)((buf[12] << 8) | buf[13]);
        if (eth_type != 0x0800) continue; /* IPv4 */

        const uint8_t *ip = buf + 14;
        size_t ip_rem = (size_t)n - 14;
        uint8_t ihl = (uint8_t)((ip[0] & 0x0f) * 4);
        if (ihl < 20 || ip_rem < ihl) continue;
        uint16_t ip_total = (uint16_t)((ip[2] << 8) | ip[3]);
        if (ip_total < ihl) continue;
        if (ip_total > ip_rem) ip_total = (uint16_t)ip_rem;
        uint8_t proto = ip[9];
        const uint8_t *l4 = ip + ihl;
        size_t l4_len = (size_t)ip_total - ihl;

        if (proto == 6 && l4_len >= 20) {
            uint16_t sport = (uint16_t)((l4[0] << 8) | l4[1]);
            uint16_t dport = (uint16_t)((l4[2] << 8) | l4[3]);
            uint8_t doff = (uint8_t)(((l4[12] >> 4) & 0x0f) * 4);
            if (doff < 20 || l4_len < doff) continue;
            if (sport != tcp_rdv_port && dport != tcp_rdv_port) continue;
            const uint8_t *payload = l4 + doff;
            size_t plen = l4_len - doff;
            if (plen == 0) continue;
            tcp_pkts++;
            tcp_bytes += plen;
            for (int i = 0; NEEDLES[i]; i++) {
                if (find_ci(payload, plen, NEEDLES[i])) {
                    tcp_hits++;
                    if (strlen(hit_detail) < 400) {
                        snprintf(hit_detail + strlen(hit_detail), sizeof(hit_detail) - strlen(hit_detail),
                                 "TCP:%s ", NEEDLES[i]);
                    }
                }
            }
        } else if (proto == 17 && l4_len >= 8) {
            uint16_t sport = (uint16_t)((l4[0] << 8) | l4[1]);
            uint16_t dport = (uint16_t)((l4[2] << 8) | l4[3]);
            uint16_t ulen = (uint16_t)((l4[4] << 8) | l4[5]);
            if (ulen < 8 || ulen > l4_len) continue;
            if (sport == ign_u1 || dport == ign_u1 || sport == ign_u2 || dport == ign_u2) {
                stun_pkts++;
                continue;
            }
            const uint8_t *payload = l4 + 8;
            size_t plen = (size_t)ulen - 8;
            if (plen == 0) continue;
            udp_pkts++;
            udp_bytes += plen;
            udp_len_sum += plen;
            udp_len_sq_sum += (double)plen * (double)plen;
            if (udp_pkts == 1 || plen < udp_min_len) udp_min_len = plen;
            if (plen > udp_max_len) udp_max_len = plen;
            if (plen < 65536 && !udp_len_seen[plen]) {
                udp_len_seen[plen] = 1;
                udp_distinct_lens++;
            }
            for (size_t i = 0; i < plen; i++) udp_freq[payload[i]]++;
            for (int i = 0; NEEDLES[i]; i++) {
                if (find_ci(payload, plen, NEEDLES[i])) {
                    udp_hits++;
                    if (strlen(hit_detail) < 400) {
                        snprintf(hit_detail + strlen(hit_detail), sizeof(hit_detail) - strlen(hit_detail),
                                 "UDP:%s ", NEEDLES[i]);
                    }
                }
            }
        }
    }
    close(fd);

    double entropy = 0.0;
    if (udp_bytes > 0) {
        for (int b = 0; b < 256; b++) {
            if (udp_freq[b] == 0) continue;
            double p = (double)udp_freq[b] / (double)udp_bytes;
            entropy -= p * log2(p);
        }
    }
    double mean_len = 0.0, stdev_len = 0.0;
    if (udp_pkts > 0) {
        mean_len = (double)udp_len_sum / (double)udp_pkts;
        double var = (udp_len_sq_sum / (double)udp_pkts) - (mean_len * mean_len);
        if (var < 0.0) var = 0.0;
        stdev_len = sqrt(var);
    }

    FILE *fp = fopen(out_path, "w");
    if (!fp) { perror("fopen"); return 1; }
    fprintf(fp, "TCP_PKTS=%llu\n", (unsigned long long)tcp_pkts);
    fprintf(fp, "TCP_BYTES=%llu\n", (unsigned long long)tcp_bytes);
    fprintf(fp, "TCP_HITS=%llu\n", (unsigned long long)tcp_hits);
    fprintf(fp, "UDP_PKTS=%llu\n", (unsigned long long)udp_pkts);
    fprintf(fp, "UDP_BYTES=%llu\n", (unsigned long long)udp_bytes);
    fprintf(fp, "UDP_HITS=%llu\n", (unsigned long long)udp_hits);
    fprintf(fp, "STUN_PKTS=%llu\n", (unsigned long long)stun_pkts);
    fprintf(fp, "UDP_ENTROPY=%.4f\n", entropy);
    fprintf(fp, "UDP_MEAN_LEN=%.2f\n", mean_len);
    fprintf(fp, "UDP_STDEV_LEN=%.2f\n", stdev_len);
    fprintf(fp, "UDP_MIN_LEN=%llu\n", (unsigned long long)udp_min_len);
    fprintf(fp, "UDP_MAX_LEN=%llu\n", (unsigned long long)udp_max_len);
    fprintf(fp, "UDP_DISTINCT_LENS=%llu\n", (unsigned long long)udp_distinct_lens);
    fprintf(fp, "HIT_DETAIL=\"%s\"\n", hit_detail);
    fclose(fp);
    return 0;
}
EOF
gcc -O2 -Wall -o "$WORK_DIR/dpi_audit" "$WORK_DIR/dpi_audit.c" -lm
ok "Compiled zero-dependency AF_PACKET DPI analyzer"

# 2. Generate self-signed cert for local decoy HTTPS fallback server (offline-safe)
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK_DIR/decoy.key" \
    -out "$WORK_DIR/decoy.crt" \
    -days 1 -subj "/CN=decoy.local" >/dev/null 2>&1

cat <<'EOF' > "$WORK_DIR/decoy_server.c"
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : 18443;
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    listen(s, 16);
    while (!g_stop) {
        int c = accept(s, NULL, NULL);
        if (c < 0) continue;
        char buf[1024];
        ssize_t n = recv(c, buf, sizeof(buf), 0);
        if (n > 0) {
            const char *resp = "HTTP/1.1 200 OK\r\nServer: Decoy-Fallback/1.0\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nConnection: close\r\n\r\nFALLBACK_DECOY_OK";
            (void)send(c, resp, strlen(resp), 0);
        }
        close(c);
    }
    close(s);
    return 0;
}
EOF
gcc -O2 -Wall -o "$WORK_DIR/decoy_server" "$WORK_DIR/decoy_server.c"

# 3. Create isolated 3-netns topology: vm_dpi_a <-> vm_dpi_hub <-> vm_dpi_b
for ns in "$NS_HUB" "$NS_A" "$NS_B"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done
ip link add veth_da type veth peer name veth_ha
ip link set veth_da netns "$NS_A"
ip link set veth_ha netns "$NS_HUB"

ip link add veth_db type veth peer name veth_hb
ip link set veth_db netns "$NS_B"
ip link set veth_hb netns "$NS_HUB"

ip netns exec "$NS_HUB" ip addr add 10.200.1.1/24 dev veth_ha
ip netns exec "$NS_HUB" ip link set veth_ha up
ip netns exec "$NS_HUB" ip addr add 10.200.2.1/24 dev veth_hb
ip netns exec "$NS_HUB" ip link set veth_hb up
ip netns exec "$NS_HUB" sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "$NS_A" ip addr add 10.200.1.2/24 dev veth_da
ip netns exec "$NS_A" ip link set veth_da up
ip netns exec "$NS_A" ip route add default via 10.200.1.1

ip netns exec "$NS_B" ip addr add 10.200.2.2/24 dev veth_db
ip netns exec "$NS_B" ip link set veth_db up
ip netns exec "$NS_B" ip route add default via 10.200.2.1
ok "Created isolated netns topology: $NS_A (10.200.1.2) <-> $NS_HUB (10.200.1.1|10.200.2.1) <-> $NS_B (10.200.2.2)"

# 4. Start decoy TLS server (openssl s_server) on 127.0.0.1:18443 inside vm_dpi_hub
ip netns exec "$NS_HUB" openssl s_server \
    -accept 127.0.0.1:18443 \
    -cert "$WORK_DIR/decoy.crt" \
    -key "$WORK_DIR/decoy.key" \
    -www -quiet >"$WORK_DIR/decoy.log" 2>&1 &
DECOY_PID=$!
sleep 0.5

# 5. Start real veilmesh-rendezvous in vm_dpi_hub
RDV_SHORT_ID="766d73686f727431"
RDV_SNI="decoy.local"
if [ -n "${VEILMESH_RDV_KEY:-}" ]; then
    ip netns exec "$NS_HUB" env NO_COLOR=1 "$RDV_BIN" \
        --listen 0.0.0.0:8443 \
        --fallback 127.0.0.1:18443 \
        --server-key "$VEILMESH_RDV_KEY" \
        --short-id "$RDV_SHORT_ID" \
        --reflector-ports 3478,3479 \
        >"$WORK_DIR/rdv.log" 2>&1 &
else
    ip netns exec "$NS_HUB" env NO_COLOR=1 "$RDV_BIN" \
        --listen 0.0.0.0:8443 \
        --fallback 127.0.0.1:18443 \
        --short-id "$RDV_SHORT_ID" \
        --reflector-ports 3478,3479 \
        >"$WORK_DIR/rdv.log" 2>&1 &
fi
RDV_PID=$!

SERVER_PUB="${VEILMESH_RDV_PUB:-}"
if [ -z "$SERVER_PUB" ]; then
    i=0
    while [ "$i" -lt 30 ]; do
        if [ -f "$WORK_DIR/rdv.log" ]; then
            SERVER_PUB="$(sed 's/\x1b\[[0-9;]*m//g' "$WORK_DIR/rdv.log" | grep -oE 'server_pub=[0-9a-f]{64}' | head -n 1 | cut -d= -f2 || true)"
            if [ -n "$SERVER_PUB" ]; then
                break
            fi
        fi
        sleep 0.2
        i=$((i + 1))
    done
else
    sleep 0.4
fi
if [ -z "$SERVER_PUB" ]; then
    fail "Failed to capture ephemeral server_pub from veilmesh-rendezvous"
    cat "$WORK_DIR/rdv.log" >&2 || true
    exit 1
fi
ok "Started veilmesh-rendezvous (TCP 8443 + UDP 3478,3479), server_pub captured"

# 6. Generate a valid signed veilmesh://join?... URI using apps/panel-web/crypto.mjs
if [ -n "${VEILMESH_JOIN_URI:-}" ]; then
    JOIN_URI="$VEILMESH_JOIN_URI"
    ok "Using VEILMESH_JOIN_URI from environment"
else
    NODE_BIN="$(find_node || true)"
    if [ -z "$NODE_BIN" ]; then
        fail "node not found to sign InviteUri (set VEILMESH_JOIN_URI env var)"
        exit 1
    fi
    CRYPTO_MJS="$(to_node_path "$REPO_ROOT/apps/panel-web/crypto.mjs" "$NODE_BIN")"
    GEN_MJS="$WORK_DIR/gen_invite.mjs"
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
  network_name: "dpi-audit",
  server_pubkey: process.argv[5],
  sni: process.argv[6],
  network_key: nk,
});
process.stdout.write(mod.encodeInviteUri(invite));
EOF
    GEN_MJS_ARG="$(to_node_path "$GEN_MJS" "$NODE_BIN")"
    JOIN_URI="$("$NODE_BIN" "$GEN_MJS_ARG" "$CRYPTO_MJS" "10.200.1.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" | tr -d '\r\n')"
    if printf '%s' "$JOIN_URI" | grep -q '^veilmesh://join?'; then
        ok "Generated Ed25519-signed veilmesh://join?... URI via crypto.mjs"
    else
        fail "Failed to generate valid InviteUri"
        exit 1
    fi
fi

# 7. Start AF_PACKET sniffer on veth_ha BEFORE starting daemons so we capture handshakes + data
ip netns exec "$NS_HUB" "$WORK_DIR/dpi_audit" veth_ha "$WORK_DIR/dpi_report.txt" 8443 3478 3479 &
CAP_PID=$!
sleep 0.3

# 8. Start two real veilmesh-daemon nodes (zero --peer!) using --tun-mode auto
mkdir -p "$WORK_DIR/data_a" "$WORK_DIR/data_b"
ip netns exec "$NS_A" "$DAEMON_BIN" \
    --listen-udp 0.0.0.0:41820 \
    --api-listen 127.0.0.1:18921 \
    --data-dir "$WORK_DIR/data_a" \
    --tun-name vm0 \
    --tun-mode auto \
    --mesh-cidr-v4 10.196.0.0/16 \
    --join-uri "$JOIN_URI" \
    --reflector-ports 3478,3479 \
    >"$WORK_DIR/daemon_a.log" 2>&1 &
DAEMON_A_PID=$!

# Point node B to hub's B-side IP (10.200.2.1:8443) via --rendezvous override
ip netns exec "$NS_B" "$DAEMON_BIN" \
    --listen-udp 0.0.0.0:41821 \
    --api-listen 127.0.0.1:18922 \
    --data-dir "$WORK_DIR/data_b" \
    --tun-name vm0 \
    --tun-mode auto \
    --mesh-cidr-v4 10.196.0.0/16 \
    --join-uri "$JOIN_URI" \
    --rendezvous 10.200.2.1:8443 \
    --reflector-ports 3478,3479 \
    >"$WORK_DIR/daemon_b.log" 2>&1 &
DAEMON_B_PID=$!

# Wait for both daemons to establish ObfUDP v2 session (active_sessions >= 1)
SESS_OK=0
i=0
while [ "$i" -lt 40 ]; do
    ST_A="$(ip netns exec "$NS_A" curl -sf --max-time 2 http://127.0.0.1:18921/api/status 2>/dev/null || true)"
    ST_B="$(ip netns exec "$NS_B" curl -sf --max-time 2 http://127.0.0.1:18922/api/status 2>/dev/null || true)"
    if printf '%s' "$ST_A" | grep -qE '"active_sessions":[1-9]' && printf '%s' "$ST_B" | grep -qE '"active_sessions":[1-9]'; then
        SESS_OK=1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

if [ "$SESS_OK" -eq 1 ]; then
    ok "Dual daemons auto-discovered via StealthTLS v2 + VMP1 + ObfUDP v2 (zero --peer)"
else
    fail "Daemons failed to reach active_sessions >= 1 within 20s"
    tail -n 20 "$WORK_DIR/daemon_a.log" >&2 || true
    tail -n 20 "$WORK_DIR/daemon_b.log" >&2 || true
fi

# 9. Drive real varied-size ICMP traffic over vm0 (ObfUDP v2) to populate capture with padding variance
VIP_B="$(printf '%s' "$ST_B" | grep -oE '"virtual_ipv4":"[^"]+"' | cut -d'"' -f4 || true)"
if [ -n "$VIP_B" ]; then
    info "Sending varied-size real ICMP payloads from $NS_A -> $VIP_B over ObfUDP v2"
    for sz in 32 64 128 256 512 900; do
        ip netns exec "$NS_A" ping -c 4 -W 2 -i 0.08 -s "$sz" "$VIP_B" >/dev/null 2>&1 || true
    done
    PING_CHECK="$(ip netns exec "$NS_A" ping -c 5 -W 2 -i 0.1 "$VIP_B" 2>&1 || true)"
    if printf '%s' "$PING_CHECK" | grep -qE '[1-5] received'; then
        ok "Real ICMP traffic passed through ObfUDP v2 tunnel ($NS_A -> $VIP_B)"
    else
        fail "ICMP over vm0 ($NS_A -> $VIP_B) failed: $(printf '%s' "$PING_CHECK" | tail -n 2)"
    fi
else
    fail "Could not extract virtual_ipv4 of node B"
fi

# Give sniffer a moment to flush, then stop capture
sleep 0.5
kill_pid "$CAP_PID"
CAP_PID=""

if [ -f "$WORK_DIR/dpi_report.txt" ]; then
    info "DPI Capture Report:"
    sed 's/^/  /' "$WORK_DIR/dpi_report.txt"
    . "$WORK_DIR/dpi_report.txt"

    if [ "$TCP_PKTS" -gt 0 ] && [ "$TCP_HITS" -eq 0 ]; then
        ok "StealthTLS v2 TCP payload audit: $TCP_PKTS pkts ($TCP_BYTES bytes), 0 plaintext markers"
    else
        fail "StealthTLS v2 TCP audit failed: pkts=$TCP_PKTS hits=$TCP_HITS detail='$HIT_DETAIL'"
    fi

    if [ "$UDP_PKTS" -gt 0 ] && [ "$UDP_HITS" -eq 0 ]; then
        ok "ObfUDP v2 UDP payload audit: $UDP_PKTS pkts ($UDP_BYTES bytes), 0 plaintext markers"
    else
        fail "ObfUDP v2 UDP audit failed: pkts=$UDP_PKTS hits=$UDP_HITS detail='$HIT_DETAIL'"
    fi

    ENT_OK="$(awk -v e="$UDP_ENTROPY" 'BEGIN { print (e >= 7.2) ? 1 : 0 }')"
    if [ "$ENT_OK" -eq 1 ]; then
        ok "ObfUDP v2 Shannon entropy = $UDP_ENTROPY bits/byte (>= 7.2 threshold)"
    else
        fail "ObfUDP v2 Shannon entropy = $UDP_ENTROPY bits/byte (< 7.2 threshold)"
    fi

    VAR_OK="$(awk -v s="$UDP_STDEV_LEN" -v d="$UDP_DISTINCT_LENS" 'BEGIN { print (s > 0 && d > 1) ? 1 : 0 }')"
    if [ "$VAR_OK" -eq 1 ]; then
        ok "ObfUDP v2 length variance confirmed: min=$UDP_MIN_LEN max=$UDP_MAX_LEN mean=$UDP_MEAN_LEN stdev=$UDP_STDEV_LEN distinct=$UDP_DISTINCT_LENS"
    else
        fail "ObfUDP v2 lacks length variance: stdev=$UDP_STDEV_LEN distinct=$UDP_DISTINCT_LENS"
    fi
else
    fail "Missing DPI report file"
fi

# 10. Active-probe tests against StealthTLS v2 port 10.200.1.1:8443
# Probe A: Unauthorized HTTPS curl -> must reach decoy openssl s_server (CN=decoy.local / s_server HTML)
PROBE_CURL="$(ip netns exec "$NS_A" curl -sk --max-time 4 https://10.200.1.1:8443/ 2>&1 || true)"
PROBE_A_HIT="$(printf '%s' "$PROBE_CURL" | grep -ioE 'veilmesh|vmp1|noise_ik|stealthtls' | head -n 1 || true)"
if [ -n "$PROBE_A_HIT" ]; then
    fail "Probe A (HTTPS curl) matched '$PROBE_A_HIT' (snippet: $(printf '%s' "$PROBE_CURL" | grep -i -m 1 "$PROBE_A_HIT" | head -c 120))"
elif printf '%s' "$PROBE_CURL" | grep -qiE 's_server|CIPHER|Ciphers|HTML|openssl'; then
    ok "Probe A (unauthorized HTTPS curl) transparently reached decoy fallback"
else
    fail "Probe A (unauthorized HTTPS curl) unexpected response: $(printf '%s' "$PROBE_CURL" | head -c 120)"
fi

# Probe B: Random garbage bytes -> must transparently close/fallback with zero signature leakage
cat <<'EOF' > "$WORK_DIR/raw_probe.c"
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &addr.sin_addr);
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) { printf("CONNECT_FAIL\n"); return 0; }
    unsigned char junk[128];
    int rfd = open("/dev/urandom", O_RDONLY);
    if (rfd >= 0) { (void)read(rfd, junk, sizeof(junk)); close(rfd); }
    (void)send(s, junk, sizeof(junk), 0);
    char resp[512];
    ssize_t n = recv(s, resp, sizeof(resp) - 1, 0);
    if (n <= 0) {
        printf("SILENT_CLOSE\n");
    } else {
        resp[n] = '\0';
        printf("BYTES:%zd:", n);
        for (ssize_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)resp[i];
            putchar((c >= 32 && c < 127) ? c : '.');
        }
        putchar('\n');
    }
    close(s);
    return 0;
}
EOF
gcc -O2 -Wall -o "$WORK_DIR/raw_probe" "$WORK_DIR/raw_probe.c"
PROBE_GARBAGE="$(ip netns exec "$NS_A" "$WORK_DIR/raw_probe" 10.200.1.1 8443 2>&1 || true)"
if printf '%s' "$PROBE_GARBAGE" | grep -qiE 'veilmesh|vmp1|noise_ik|stealthtls'; then
    fail "Probe B (random garbage) leaked VeilMesh signature: $PROBE_GARBAGE"
else
    ok "Probe B (random garbage) safely handled ($PROBE_GARBAGE)"
fi

# Probe C: Legacy TLS 1.2 probe -> must reach decoy cert (CN=decoy.local) or close cleanly
PROBE_TLS12="$(printf 'Q\n' | ip netns exec "$NS_A" openssl s_client -connect 10.200.1.1:8443 -tls1_2 -servername decoy.local 2>&1 || true)"
if printf '%s' "$PROBE_TLS12" | grep -qiE 'veilmesh|vmp1|noise_ik|stealthtls'; then
    fail "Probe C (TLS 1.2) leaked VeilMesh signature!"
elif printf '%s' "$PROBE_TLS12" | grep -qE 'CN *= *decoy\.local'; then
    ok "Probe C (legacy TLS 1.2 probe) transparently received decoy certificate (CN=decoy.local)"
elif printf '%s' "$PROBE_TLS12" | grep -qiE 'no peer certificate|alert|closed|handshake failure'; then
    ok "Probe C (legacy TLS 1.2 probe) cleanly rejected/closed with zero leakage"
else
    fail "Probe C (legacy TLS 1.2 probe) unexpected output: $(printf '%s' "$PROBE_TLS12" | head -n 5)"
fi

printf 'SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
