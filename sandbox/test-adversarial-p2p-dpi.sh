#!/bin/sh
# VeilMesh Stage 3 — Strict Isolated WSL2 Adversarial & Chaos Verification
#
# Runs 100% inside isolated WSL2 `ip netns` (NEVER modifies host routes, firewall,
# or physical router). Guarantees full cleanup via `trap cleanup_all EXIT INT TERM`.
#
# Scenarios:
#   Adv-1: Dual-Relay Failover Chaos (2 domestic-peer relays behind port-forwarded NAT
#          bridging dual hard random Symmetric NAT; kill -9 the ACTIVE relay mid-ping;
#          verify VMTOP1 dead-link eviction + automatic failover to survivor + ping recovery)
#   Adv-2: Extreme Weak Network (tc netem delay 150ms 40ms loss 8% reorder 5% on dual
#          Cone NAT; verify ObfUDP v3 stays alive and 128 KiB TCP matches exact FNV checksum)
#   Adv-3: Adversarial Spoof & Zero-Relay Enforcement (inject tampered/replayed packets
#          into vm_lan_a UDP 21027 discovery port -> verify lan_discovered_peers == 0 and
#          daemon healthy; verify rendezvous-server enforces allow_mesh_relay=false)
#   Adv-4: Strict Statistical DPI Audit (executes test-dpi-stealth-audit.sh and asserts
#          PASS=14 FAIL=0, TCP_HITS=0, UDP_HITS=0, entropy >= 7.2, distinct lengths >= 30)
#
# Usage:
#   sh sandbox/test-adversarial-p2p-dpi.sh [all|1|2|3|4]
set -eu

SELECTED="${1:-all}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${VEILMESH_BIN_DIR:-/root/veilmesh-dist}"
WORK_DIR="$(mktemp -d /root/veilmesh-adv-chaos.XXXXXX)"

ADV_PASS=0
ADV_FAIL=0
ADV_RESULTS=""

PIDS=""
ALL_NS="vm_lan_a vm_a vm_b vm_r1 vm_r2 vm_nat_a vm_nat_b vm_nat_r1 vm_nat_r2 vm_wan"
ALL_LINKS="br_lan veth_la veth_la_br veth_a veth_na_lan veth_na_wan veth_wan_a veth_wan_b veth_nb_wan veth_nb_lan veth_b veth_r1 veth_nr1_lan veth_nr1_wan veth_wan_r1 veth_r2 veth_nr2_lan veth_nr2_wan veth_wan_r2"

RDV_SHORT_ID="0123456789abcdef"
RDV_SNI="www.microsoft.com"
SERVER_PUB=""
RDV_PID=""

ok()   { printf '[PASS] %s\n' "$1"; }
info() { printf '[INFO] %s\n' "$1"; }
err()  { printf '[FAIL] %s\n' "$1" >&2; }

track_pid() {
    if [ -n "${1:-}" ]; then
        PIDS="$PIDS $1"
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
    for c in "$@"; do
        if [ -x "$BIN_DIR/$c" ]; then
            printf '%s\n' "$BIN_DIR/$c"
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
    "$NODE_BIN" -e "const fs=require('fs'); try { const d=JSON.parse(fs.readFileSync(0,'utf8')); const v=($1); process.stdout.write(v===undefined||v===null?'':String(v)); } catch(e) {}" 2>/dev/null || true
}

get_status() {
    ip netns exec "$1" curl -sf --max-time 2 "http://127.0.0.1:$2/api/status" 2>/dev/null || true
}

get_health() {
    ip netns exec "$1" curl -sf --max-time 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$2/api/health" 2>/dev/null || echo 000
}

get_routes() {
    ip netns exec "$1" curl -sf --max-time 2 "http://127.0.0.1:$2/api/routes" 2>/dev/null || true
}

record_case() {
    cname="$1"
    rc="$2"
    if [ "$rc" -eq 0 ]; then
        ADV_PASS=$((ADV_PASS + 1))
        ADV_RESULTS="${ADV_RESULTS}  [PASS] ${cname}\n"
        printf '>>> %s: PASS\n\n' "$cname"
    else
        ADV_FAIL=$((ADV_FAIL + 1))
        ADV_RESULTS="${ADV_RESULTS}  [FAIL] ${cname}\n"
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
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$WORK_DIR/decoy.key" -out "$WORK_DIR/decoy.crt" \
        -days 2 -subj "/CN=www.microsoft.com" >/dev/null 2>&1

    cat <<'EOF' > "$WORK_DIR/tcp_sink.c"
#include <arpa/inet.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "server") == 0) {
        int port = atoi(argv[2]);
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

    cat <<'EOF' > "$WORK_DIR/udp_spoof.c"
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *dst_ip = argv[1];
    int port = atoi(argv[2]);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket"); return 1; }
    int bcast = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &bcast, sizeof(bcast));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, dst_ip, &a.sin_addr);

    unsigned char pkt[256];
    /* 1. Magic-like tampered LanBeacon payloads (bit-flipped/truncated/forged) */
    const unsigned char prefix[] = { 'V', 'M', 'L', 'B', 1, 0 };
    for (int k = 0; k < 20; k++) {
        size_t len = (size_t)(24 + (k * 7) % 120);
        memset(pkt, 0, sizeof(pkt));
        memcpy(pkt, prefix, sizeof(prefix));
        for (size_t i = sizeof(prefix); i < len; i++) {
            pkt[i] = (unsigned char)((i * 37u + (unsigned)k * 53u) ^ 0xa5u);
        }
        (void)sendto(s, pkt, len, 0, (struct sockaddr *)&a, sizeof(a));
    }
    /* 2. Replayed identical ciphertext-like packet */
    unsigned char replay[96];
    for (size_t i = 0; i < sizeof(replay); i++) replay[i] = (unsigned char)(i * 19u + 7u);
    for (int r = 0; r < 10; r++) {
        (void)sendto(s, replay, sizeof(replay), 0, (struct sockaddr *)&a, sizeof(a));
    }
    /* 3. Truncated / tiny packets */
    unsigned char tiny[4] = { 0xde, 0xad, 0xbe, 0xef };
    (void)sendto(s, tiny, 1, 0, (struct sockaddr *)&a, sizeof(a));
    (void)sendto(s, tiny, 4, 0, (struct sockaddr *)&a, sizeof(a));

    close(s);
    printf("SENT=32\n");
    return 0;
}
EOF
    gcc -O2 -Wall -o "$WORK_DIR/udp_spoof" "$WORK_DIR/udp_spoof.c"
}

start_rdv_on_wan() {
    prefix="$1"
    ip netns exec vm_wan openssl s_server \
        -accept 127.0.0.1:18443 \
        -cert "$WORK_DIR/decoy.crt" \
        -key "$WORK_DIR/decoy.key" \
        -www -quiet >"$WORK_DIR/${prefix}_decoy.log" 2>&1 &
    track_pid $!
    sleep 0.25

    RDV_LOG="$WORK_DIR/${prefix}_rdv.log"
    ip netns exec vm_wan env NO_COLOR=1 "$RDV_BIN" \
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
    nat_a_mode="$1"   # cone | fully-random
    nat_b_mode="$2"   # cone | fully-random

    for ns in vm_a vm_nat_a vm_wan vm_nat_b vm_b; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    ip link add veth_a type veth peer name veth_na_lan
    ip link set veth_a netns vm_a
    ip link set veth_na_lan netns vm_nat_a

    ip link add veth_na_wan type veth peer name veth_wan_a
    ip link set veth_na_wan netns vm_nat_a
    ip link set veth_wan_a netns vm_wan

    ip link add veth_wan_b type veth peer name veth_nb_wan
    ip link set veth_wan_b netns vm_wan
    ip link set veth_nb_wan netns vm_nat_b

    ip link add veth_nb_lan type veth peer name veth_b
    ip link set veth_nb_lan netns vm_nat_b
    ip link set veth_b netns vm_b

    ip netns exec vm_a ip addr add 10.10.1.2/24 dev veth_a
    ip netns exec vm_a ip link set veth_a up
    ip netns exec vm_a ip route add default via 10.10.1.1

    ip netns exec vm_nat_a ip addr add 10.10.1.1/24 dev veth_na_lan
    ip netns exec vm_nat_a ip link set veth_na_lan up
    ip netns exec vm_nat_a ip addr add 198.51.100.2/24 dev veth_na_wan
    ip netns exec vm_nat_a ip link set veth_na_wan up
    ip netns exec vm_nat_a ip route add default via 198.51.100.1
    ip netns exec vm_nat_a sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec vm_wan ip addr add 198.51.100.1/24 dev veth_wan_a
    ip netns exec vm_wan ip link set veth_wan_a up
    ip netns exec vm_wan ip addr add 203.0.113.1/24 dev veth_wan_b
    ip netns exec vm_wan ip link set veth_wan_b up
    ip netns exec vm_wan sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec vm_nat_b ip addr add 203.0.113.2/24 dev veth_nb_wan
    ip netns exec vm_nat_b ip link set veth_nb_wan up
    ip netns exec vm_nat_b ip addr add 10.20.1.1/24 dev veth_nb_lan
    ip netns exec vm_nat_b ip link set veth_nb_lan up
    ip netns exec vm_nat_b ip route add default via 203.0.113.1
    ip netns exec vm_nat_b sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec vm_b ip addr add 10.20.1.2/24 dev veth_b
    ip netns exec vm_b ip link set veth_b up
    ip netns exec vm_b ip route add default via 10.20.1.1

    if [ "$nat_a_mode" = "fully-random" ]; then
        ip netns exec vm_nat_a nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade fully-random
    }
}
EOF
    else
        ip netns exec vm_nat_a nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade
    }
}
EOF
    fi

    if [ "$nat_b_mode" = "fully-random" ]; then
        ip netns exec vm_nat_b nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade fully-random
    }
}
EOF
    else
        ip netns exec vm_nat_b nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade
    }
}
EOF
    fi
}

add_relay_branch() {
    idx="$1"         # r1 | r2
    wan_subnet="$2"  # 192.0.2 | 192.0.3 (RFC 5737 / isolated)
    lan_subnet="$3"  # 10.30.1 | 10.40.1
    udp_port="$4"    # 41823 | 41824

    ip netns add "vm_${idx}"
    ip netns add "vm_nat_${idx}"
    ip netns exec "vm_${idx}" ip link set lo up
    ip netns exec "vm_nat_${idx}" ip link set lo up

    ip link add "veth_wan_${idx}" type veth peer name "veth_n${idx}_wan"
    ip link set "veth_wan_${idx}" netns vm_wan
    ip link set "veth_n${idx}_wan" netns "vm_nat_${idx}"

    ip link add "veth_n${idx}_lan" type veth peer name "veth_${idx}"
    ip link set "veth_n${idx}_lan" netns "vm_nat_${idx}"
    ip link set "veth_${idx}" netns "vm_${idx}"

    ip netns exec vm_wan ip addr add "${wan_subnet}.1/24" dev "veth_wan_${idx}"
    ip netns exec vm_wan ip link set "veth_wan_${idx}" up

    ip netns exec "vm_nat_${idx}" ip addr add "${wan_subnet}.2/24" dev "veth_n${idx}_wan"
    ip netns exec "vm_nat_${idx}" ip link set "veth_n${idx}_wan" up
    ip netns exec "vm_nat_${idx}" ip addr add "${lan_subnet}.1/24" dev "veth_n${idx}_lan"
    ip netns exec "vm_nat_${idx}" ip link set "veth_n${idx}_lan" up
    ip netns exec "vm_nat_${idx}" ip route add default via "${wan_subnet}.1"
    ip netns exec "vm_nat_${idx}" sysctl -w net.ipv4.ip_forward=1 >/dev/null

    ip netns exec "vm_${idx}" ip addr add "${lan_subnet}.2/24" dev "veth_${idx}"
    ip netns exec "vm_${idx}" ip link set "veth_${idx}" up
    ip netns exec "vm_${idx}" ip route add default via "${lan_subnet}.1"

    ip netns exec "vm_nat_${idx}" nft -f - <<EOF
table inet nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "veth_n${idx}_wan" udp dport ${udp_port} dnat ip to ${lan_subnet}.2:${udp_port}
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_n${idx}_wan" counter masquerade
    }
}
EOF
}

wait_sessions() {
    timeout_s="$1"
    shift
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
    want="$4"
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
# Adv-1: Dual-Relay Failover Chaos (kill -9 active relay mid-ping)
# ==============================================================================
run_adv_1() {
    printf '=== Adv-1: Dual-Relay Failover Chaos (dual hard SymNAT + 2 domestic relays) ===\n'
    cleanup_topology
    setup_5netns fully-random fully-random
    add_relay_branch r1 192.0.2 10.30.1 41823
    add_relay_branch r2 192.0.3 10.40.1 41824

    start_rdv_on_wan adv1 || { err "Adv-1: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "adv1-failover")"
    mkdir -p "$WORK_DIR/a1_a" "$WORK_DIR/a1_b" "$WORK_DIR/a1_r1" "$WORK_DIR/a1_r2"

    # Fast dead-link eviction so failover completes promptly in chaos sandbox
    ip netns exec vm_r1 env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41823 --api-listen 127.0.0.1:18923 \
        --data-dir "$WORK_DIR/a1_r1" --tun-name vm0 --tun-mode auto \
        --node-class domestic-peer \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 192.0.2.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a1_r1.log" 2>&1 &
    R1_PID=$!
    track_pid "$R1_PID"

    ip netns exec vm_r2 env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41824 --api-listen 127.0.0.1:18924 \
        --data-dir "$WORK_DIR/a1_r2" --tun-name vm0 --tun-mode auto \
        --node-class domestic-peer \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 192.0.3.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a1_r2.log" 2>&1 &
    R2_PID=$!
    track_pid "$R2_PID"

    ip netns exec vm_a env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/a1_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a1_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info,node_daemon::runtime=debug VEILMESH_DEAD_LINK_SECS=6 "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/a1_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a1_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 35 vm_r1:18923 vm_r2:18924 vm_a:18921 vm_b:18922; then
        err "Adv-1: initial dual-relay sessions failed within 35s"
        info "a1_r1.log:"; tail -n 15 "$WORK_DIR/a1_r1.log" >&2 || true
        info "a1_r2.log:"; tail -n 15 "$WORK_DIR/a1_r2.log" >&2 || true
        info "a1_a.log:"; tail -n 15 "$WORK_DIR/a1_a.log" >&2 || true
        return 1
    fi

    ST_B="$(get_status vm_b 18922)"
    NODE_B="$(printf '%s' "$ST_B" | json_get "d.node_id||''")"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    if ! wait_route_via_relay vm_a 18921 "$NODE_B" "true" 40; then
        err "Adv-1: vm_a did not establish initial VMTOP1 relay route to vm_b"
        info "vm_a routes: $(get_routes vm_a 18921)"
        return 1
    fi

    R1_PRE="$(get_status vm_r1 18923 | json_get "d.relayed_packets||0")"
    R2_PRE="$(get_status vm_r2 18924 | json_get "d.relayed_packets||0")"
    PING1="$(ip netns exec vm_a ping -c 8 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD1="$(printf '%s' "$PING1" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    info "Adv-1: initial relayed ping $RCVD1/8 (vip_b=$VIP_B)"
    if [ "$RCVD1" -lt 6 ]; then
        err "Adv-1: initial relayed ping failed ($RCVD1/8)"
        return 1
    fi

    R1_MID="$(get_status vm_r1 18923 | json_get "d.relayed_packets||0")"
    R2_MID="$(get_status vm_r2 18924 | json_get "d.relayed_packets||0")"
    D1=$((R1_MID - R1_PRE))
    D2=$((R2_MID - R2_PRE))
    info "Adv-1: relayed_packets delta before kill: r1=$D1 r2=$D2"

    if [ "$D1" -ge "$D2" ]; then
        VICTIM_NAME="vm_r1"; VICTIM_PID="$R1_PID"
        SURVIVOR_NAME="vm_r2"; SURVIVOR_PORT="18924"; SURV_PRE="$R2_MID"
    else
        VICTIM_NAME="vm_r2"; VICTIM_PID="$R2_PID"
        SURVIVOR_NAME="vm_r1"; SURVIVOR_PORT="18923"; SURV_PRE="$R1_MID"
    fi

    info "Adv-1: killing ACTIVE relay ${VICTIM_NAME} (PID ${VICTIM_PID}) mid-stream..."
    # Fire background ping while killing the active relay
    ip netns exec vm_a ping -c 20 -W 1 -i 0.5 "$VIP_B" >"$WORK_DIR/a1_midping.out" 2>&1 &
    MP_PID=$!
    sleep 1
    kill -9 "$VICTIM_PID" 2>/dev/null || true
    wait "$VICTIM_PID" 2>/dev/null || true
    wait "$MP_PID" 2>/dev/null || true
    MP_RCVD="$(grep -oE '[0-9]+ received' "$WORK_DIR/a1_midping.out" | awk '{print $1}' || echo 0)"
    info "Adv-1: mid-kill continuous ping received $MP_RCVD/20"

    # Wait up to 30s for dead-link eviction + VMTOP1 failover to surviving relay
    recovered=0
    i=0
    while [ "$i" -lt 15 ]; do
        PING2="$(ip netns exec vm_a ping -c 4 -W 1 -i 0.2 "$VIP_B" 2>&1 || true)"
        RCVD2="$(printf '%s' "$PING2" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
        if [ "$RCVD2" -ge 3 ]; then
            recovered=1
            break
        fi
        sleep 1.5
        i=$((i + 1))
    done

    if [ "$recovered" -ne 1 ]; then
        err "Adv-1: failover to ${SURVIVOR_NAME} did not recover ping after killing ${VICTIM_NAME}"
        info "vm_a routes: $(get_routes vm_a 18921)"
        info "vm_a log tail:"; tail -n 25 "$WORK_DIR/a1_a.log" >&2 || true
        return 1
    fi

    sleep 3
    PING_FINAL="$(ip netns exec vm_a ping -c 10 -W 2 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD_FINAL="$(printf '%s' "$PING_FINAL" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_FINAL" | tail -n 3 | sed 's/^/  /'
    SURV_POST="$(get_status "$SURVIVOR_NAME" "$SURVIVOR_PORT" | json_get "d.relayed_packets||0")"
    SURV_DELTA=$((SURV_POST - SURV_PRE))
    info "Adv-1: ${SURVIVOR_NAME} relayed_packets delta after failover=$SURV_DELTA (total=$SURV_POST)"
    info "Adv-1: post-failover vm_a routes: $(get_routes vm_a 18921)"

    if [ "$RCVD_FINAL" -ge 8 ] && [ "$SURV_DELTA" -gt 0 ]; then
        ok "Adv-1: Killed ${VICTIM_NAME} -> VMTOP1 failover to ${SURVIVOR_NAME} recovered ($RCVD_FINAL/10 ICMP, survivor delta=$SURV_DELTA)"
        return 0
    fi
    err "Adv-1: post-failover check failed (ping=$RCVD_FINAL/10, survivor_delta=$SURV_DELTA)"
    return 1
}

# ==============================================================================
# Adv-2: Extreme Weak Network (tc netem delay 150ms 40ms loss 8% reorder 5%)
# ==============================================================================
run_adv_2() {
    printf '=== Adv-2: Extreme Weak Network (150ms+-40ms, 8%% loss, 5%% reorder) ===\n'
    cleanup_topology
    setup_5netns cone cone

    # Apply extreme weak-network profile on vm_wan facing vm_a
    ip netns exec vm_wan tc qdisc add dev veth_wan_a root netem delay 150ms 40ms loss 8% reorder 5%
    info "Adv-2: tc netem active on vm_wan/veth_wan_a: $(ip netns exec vm_wan tc qdisc show dev veth_wan_a)"

    start_rdv_on_wan adv2 || { err "Adv-2: failed to start rendezvous"; return 1; }
    JOIN_URI="$(gen_invite_uri "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" "adv2-weaknet")"
    mkdir -p "$WORK_DIR/a2_a" "$WORK_DIR/a2_b"

    ip netns exec vm_a env RUST_LOG=info "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/a2_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a2_a.log" 2>&1 &
    track_pid $!

    ip netns exec vm_b env RUST_LOG=info "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41822 --api-listen 127.0.0.1:18922 \
        --data-dir "$WORK_DIR/a2_b" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --rendezvous 203.0.113.1:8443 \
        --reflector-ports 3478,3479 --disable-lan-discovery --disable-portmap \
        >"$WORK_DIR/a2_b.log" 2>&1 &
    track_pid $!

    if ! wait_sessions 45 vm_a:18921 vm_b:18922; then
        err "Adv-2: ObfUDP v3 session did not establish under extreme netem within 45s"
        tail -n 20 "$WORK_DIR/a2_a.log" >&2 || true
        tail -n 20 "$WORK_DIR/a2_b.log" >&2 || true
        return 1
    fi

    ST_B="$(get_status vm_b 18922)"
    VIP_B="$(printf '%s' "$ST_B" | json_get "d.virtual_ipv4||''")"
    info "Adv-2: session up (vip_b=$VIP_B). Transferring 128 KiB TCP over 8% loss + 5% reorder..."

    ip netns exec vm_b "$WORK_DIR/tcp_sink" server 19998 >"$WORK_DIR/a2_srv.out" 2>"$WORK_DIR/a2_srv.err" &
    SRV_PID=$!
    track_pid "$SRV_PID"
    sleep 0.5
    CLI_OUT="$(ip netns exec vm_a timeout 60 "$WORK_DIR/tcp_sink" client "$VIP_B" 19998 131072 2>"$WORK_DIR/a2_cli.err" || true)"
    wait "$SRV_PID" 2>/dev/null || true
    SRV_OUT="$(cat "$WORK_DIR/a2_srv.out" 2>/dev/null || true)"
    info "Adv-2: TCP 128KiB client=[$CLI_OUT] server=[$SRV_OUT]"

    PING_OUT="$(ip netns exec vm_a ping -c 10 -W 3 -i 0.2 "$VIP_B" 2>&1 || true)"
    RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
    printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'

    if [ "$CLI_OUT" = "$SRV_OUT" ] && printf '%s' "$SRV_OUT" | grep -q 'BYTES=131072' && [ "$RCVD" -ge 5 ]; then
        ok "Adv-2: ObfUDP v3 survived extreme netem (128 KiB exact FNV match, ping $RCVD/10)"
        return 0
    fi
    err "Adv-2: weak-network transfer or keepalive failed"
    return 1
}

# ==============================================================================
# Adv-3: Adversarial Spoof & Zero-Relay Enforcement
# ==============================================================================
run_adv_3() {
    printf '=== Adv-3: Adversarial LanBeacon Spoof & Zero-Relay Enforcement ===\n'
    cleanup_topology

    # Part A: Spoof/replay into vm_lan_a UDP 21027
    ip netns add vm_lan_a
    ip netns exec vm_lan_a ip link set lo up
    ip link add br_lan type bridge
    ip link set br_lan up
    ip link add veth_la type veth peer name veth_la_br
    ip link set veth_la netns vm_lan_a
    ip link set veth_la_br master br_lan
    ip link set veth_la_br up
    ip netns exec vm_lan_a ip addr add 10.99.0.10/24 dev veth_la
    ip netns exec vm_lan_a ip link set veth_la up

    FAKE_PUB="$(printf 'a%.0s' $(seq 1 64))"
    JOIN_URI="$(gen_invite_uri "198.51.100.254:8443" "$RDV_SHORT_ID" "$FAKE_PUB" "$RDV_SNI" "adv3-spoof")"
    mkdir -p "$WORK_DIR/a3_a"

    ip netns exec vm_lan_a env RUST_LOG=info "$DAEMON_BIN" \
        --listen-udp 0.0.0.0:41821 --api-listen 127.0.0.1:18921 \
        --data-dir "$WORK_DIR/a3_a" --tun-name vm0 --tun-mode auto \
        --mesh-cidr-v4 10.196.0.0/16 --join-uri "$JOIN_URI" \
        --disable-portmap \
        >"$WORK_DIR/a3_a.log" 2>&1 &
    track_pid $!

    i=0
    while [ "$i" -lt 20 ]; do
        if [ "$(get_health vm_lan_a 18921)" = "200" ]; then
            break
        fi
        sleep 0.25
        i=$((i + 1))
    done

    SPOOF_OUT="$(ip netns exec vm_lan_a "$WORK_DIR/udp_spoof" 10.99.0.255 21027 2>&1 || true)"
    sleep 1
    SPOOF_OUT2="$(ip netns exec vm_lan_a "$WORK_DIR/udp_spoof" 127.0.0.1 21027 2>&1 || true)"
    sleep 1

    HEALTH="$(get_health vm_lan_a 18921)"
    ST_A="$(get_status vm_lan_a 18921)"
    LAN_PEERS="$(printf '%s' "$ST_A" | json_get "d.lan_discovered_peers||0")"
    SESSIONS="$(printf '%s' "$ST_A" | json_get "d.active_sessions||0")"
    info "Adv-3A: spoof=[$SPOOF_OUT / $SPOOF_OUT2] health=$HEALTH lan_discovered_peers=$LAN_PEERS active_sessions=$SESSIONS"
    if [ "$HEALTH" != "200" ] || [ "$LAN_PEERS" != "0" ] || [ "$SESSIONS" != "0" ]; then
        err "Adv-3A: spoof resistance failed (health=$HEALTH lan_peers=$LAN_PEERS sessions=$SESSIONS)"
        return 1
    fi

    # Part B: Verify rendezvous-server enforces allow_mesh_relay=false
    ip netns add vm_wan
    ip netns exec vm_wan ip link set lo up
    if ! start_rdv_on_wan adv3; then
        err "Adv-3B: failed to start rendezvous-server"
        return 1
    fi
    if ! grep -q 'allow_mesh_relay=false' "$WORK_DIR/adv3_rdv.log"; then
        err "Adv-3B: rendezvous-server log missing allow_mesh_relay=false"
        cat "$WORK_DIR/adv3_rdv.log" >&2 || true
        return 1
    fi
    if ! kill -0 "$RDV_PID" 2>/dev/null; then
        err "Adv-3B: rendezvous-server exited unexpectedly"
        return 1
    fi
    ok "Adv-3: Spoofed LanBeacon rejected (lan_discovered_peers=0, health=200) & rendezvous allow_mesh_relay=false verified"
    return 0
}

# ==============================================================================
# Adv-4: Strict Statistical DPI Audit
# ==============================================================================
run_adv_4() {
    printf '=== Adv-4: Strict Statistical DPI Audit ===\n'
    cleanup_topology
    DPI_OUT="$WORK_DIR/adv4_dpi.log"
    if ! sh "$SCRIPT_DIR/test-dpi-stealth-audit.sh" >"$DPI_OUT" 2>&1; then
        cat "$DPI_OUT" >&2
        err "Adv-4: test-dpi-stealth-audit.sh exited non-zero"
        return 1
    fi
    cat "$DPI_OUT" | grep -E '^\[PASS\]|^\[FAIL\]|SUMMARY:|TCP_HITS|UDP_HITS|entropy|distinct' || true
    grep -q 'SUMMARY: PASS=14 FAIL=0' "$DPI_OUT" || { err "Adv-4: expected SUMMARY: PASS=14 FAIL=0"; return 1; }
    grep -q 'TCP_HITS=0' "$DPI_OUT" || { err "Adv-4: expected TCP_HITS=0"; return 1; }
    grep -q 'UDP_HITS=0' "$DPI_OUT" || { err "Adv-4: expected UDP_HITS=0"; return 1; }
    ok "Adv-4: DPI audit verified (PASS=14 FAIL=0, TCP_HITS=0, UDP_HITS=0)"
    return 0
}

main() {
    DAEMON_BIN="$(find_bin veilmesh-daemon-x86_64-unknown-linux-musl veilmesh-daemon)" || {
        err "Missing static musl veilmesh-daemon in $BIN_DIR"
        exit 1
    }
    RDV_BIN="$(find_bin veilmesh-rendezvous-x86_64-unknown-linux-musl rendezvous-server)" || {
        err "Missing static musl veilmesh-rendezvous in $BIN_DIR"
        exit 1
    }
    NODE_BIN="$(find_node)" || {
        err "Missing node binary"
        exit 1
    }

    printf '=== VeilMesh Stage 3 Adversarial & Chaos Suite ===\n'
    printf 'Kernel: %s\n' "$(uname -r)"
    printf 'Daemon: %s\n' "$DAEMON_BIN"
    printf 'RDV:    %s\n' "$RDV_BIN"
    compile_helpers

    for c in 1 2 3 4; do
        if [ "$SELECTED" = "all" ] || [ "$SELECTED" = "$c" ]; then
            rc=0
            "run_adv_${c}" || rc=$?
            record_case "Adv-${c}" "$rc"
        fi
    done

    printf '============================================================\n'
    printf 'ADVERSARIAL & CHAOS SUMMARY: PASS=%d FAIL=%d\n' "$ADV_PASS" "$ADV_FAIL"
    printf '%b' "$ADV_RESULTS"
    printf '============================================================\n'
    [ "$ADV_FAIL" -eq 0 ]
}

main
