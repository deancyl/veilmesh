#!/bin/sh
# VeilMesh Real-Process Full Closed-Loop Kernel Sandbox Test (Dual NAT + netem + Exit Node)
#
# Topology:
#   vm_cli (10.10.1.2)
#     <-> vm_nat_a (10.10.1.1 | 198.51.100.2, nft masquerade)
#     <-> vm_wan   (198.51.100.1 | 203.0.113.1, tc netem delay 40ms 10ms loss 3%)
#                  [real veilmesh-rendezvous TCP:8443 UDP:3478,3479 + HTTP target :8080]
#     <-> vm_nat_b (203.0.113.2 | 10.20.1.1, nft masquerade)
#     <-> vm_exit  (10.20.1.2, veilmesh-fw4.sh + openclash-bypass-hook.sh + real veilmesh-daemon)
#
# Verifies:
#   1. Zero --peer auto STUN + StealthTLS v2 + VMP1 hole-punching + ObfUDP v2 session across dual NAT.
#   2. Real cross-netns ICMP ping between vm_cli and vm_exit virtual IPs over ObfUDP v2.
#   3. Real POST /api/client/exit selection and real HTTP request traversing vm_exit to vm_wan target.
#   4. Stability under tc netem delay 40ms 10ms loss 3% (session remains alive with no disconnect).
#   5. Clean teardown: veilmesh-fw4.sh down removes table inet veilmesh, preserves simulated
#      table inet openclash / table inet fw4, and leaves zero orphan veilmesh-* processes.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN_DIR="${VEILMESH_BIN_DIR:-/root/veilmesh-dist}"
FW4_SRC="$REPO_ROOT/openwrt/veilmesh-fw4.sh"
HOOK_SRC="$REPO_ROOT/openwrt/openclash-bypass-hook.sh"
WORK_DIR="$(mktemp -d /root/veilmesh-loop.XXXXXX)"

NS_CLI="vm_cli"
NS_NATA="vm_nat_a"
NS_WAN="vm_wan"
NS_NATB="vm_nat_b"
NS_EXIT="vm_exit"

RDV_PID=""
HTTP_PID=""
DECOY_PID=""
CLI_PID=""
EXIT_PID=""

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
        while kill -0 "$p" 2>/dev/null && [ "$i" -lt 25 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        kill -9 "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    fi
}

cleanup() {
    kill_pid "$CLI_PID"
    kill_pid "$EXIT_PID"
    kill_pid "$RDV_PID"
    kill_pid "$DECOY_PID"
    kill_pid "$HTTP_PID"
    for ns in "$NS_CLI" "$NS_NATA" "$NS_WAN" "$NS_NATB" "$NS_EXIT"; do
        ip netns del "$ns" >/dev/null 2>&1 || true
    done
    for v in veth_cli veth_na_lan veth_na_wan veth_wan_a veth_wan_b veth_nb_wan veth_nb_lan veth_exit; do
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

printf '=== VeilMesh Real-Process Full Closed-Loop Kernel Sandbox ===\n'
printf 'Kernel: %s\n' "$(uname -r)"
printf 'WorkDir: %s\n' "$WORK_DIR"

RDV_BIN="$(find_bin veilmesh-rendezvous-x86_64-unknown-linux-musl veilmesh-rendezvous || true)"
DAEMON_BIN="$(find_bin veilmesh-daemon-x86_64-unknown-linux-musl veilmesh-daemon || true)"
if [ -z "$RDV_BIN" ] || [ -z "$DAEMON_BIN" ]; then
    fail "Missing musl binaries in $BIN_DIR"
    exit 1
fi
ok "Located static binaries: $(basename "$RDV_BIN"), $(basename "$DAEMON_BIN")"

for tool in ip tc nft gcc curl; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        fail "Missing required tool: $tool"
        exit 1
    fi
done

# Strip CRLF if present on OpenWrt helper scripts
for pair in "veilmesh-fw4.sh:$FW4_SRC" "openclash-bypass-hook.sh:$HOOK_SRC"; do
    name="${pair%%:*}"
    src="${pair#*:}"
    if [ ! -f "$src" ]; then
        fail "Missing OpenWrt script: $src"
        exit 1
    fi
    tr -d '\r' < "$src" > "$WORK_DIR/$name"
    chmod +x "$WORK_DIR/$name"
done
FW4="$WORK_DIR/veilmesh-fw4.sh"
HOOK="$WORK_DIR/openclash-bypass-hook.sh"

# Compile tiny simulated WAN HTTP target server (reports client source IP too!)
cat <<'EOF' > "$WORK_DIR/wan_http.c"
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : 8080;
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    listen(s, 32);
    while (!g_stop) {
        struct sockaddr_in peer = {0};
        socklen_t plen = sizeof(peer);
        int c = accept(s, (struct sockaddr *)&peer, &plen);
        if (c < 0) continue;
        char req[1024];
        (void)recv(c, req, sizeof(req), 0);
        char ipbuf[64] = {0};
        inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));
        fprintf(stderr, "HTTP_ACCEPT src=%s:%u\n", ipbuf, ntohs(peer.sin_port));
        fflush(stderr);
        char body[160];
        int blen = snprintf(body, sizeof(body), "VEILMESH_WAN_TARGET_OK src=%s\n", ipbuf);
        char resp[320];
        int rlen = snprintf(resp, sizeof(resp),
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
            blen, body);
        (void)send(c, resp, (size_t)rlen, 0);
        close(c);
    }
    close(s);
    return 0;
}
EOF
gcc -O2 -Wall -o "$WORK_DIR/wan_http" "$WORK_DIR/wan_http.c"

# Clean slate & create 5 isolated netns
for ns in "$NS_CLI" "$NS_NATA" "$NS_WAN" "$NS_NATB" "$NS_EXIT"; do
    ip netns del "$ns" >/dev/null 2>&1 || true
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done

ip link add veth_cli type veth peer name veth_na_lan
ip link set veth_cli netns "$NS_CLI"
ip link set veth_na_lan netns "$NS_NATA"

ip link add veth_na_wan type veth peer name veth_wan_a
ip link set veth_na_wan netns "$NS_NATA"
ip link set veth_wan_a netns "$NS_WAN"

ip link add veth_wan_b type veth peer name veth_nb_wan
ip link set veth_wan_b netns "$NS_WAN"
ip link set veth_nb_wan netns "$NS_NATB"

ip link add veth_nb_lan type veth peer name veth_exit
ip link set veth_nb_lan netns "$NS_NATB"
ip link set veth_exit netns "$NS_EXIT"

ip netns exec "$NS_CLI" ip addr add 10.10.1.2/24 dev veth_cli
ip netns exec "$NS_CLI" ip link set veth_cli up
ip netns exec "$NS_CLI" ip route add default via 10.10.1.1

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

ip netns exec "$NS_EXIT" ip addr add 10.20.1.2/24 dev veth_exit
ip netns exec "$NS_EXIT" ip link set veth_exit up
ip netns exec "$NS_EXIT" ip route add default via 10.20.1.1
ip netns exec "$NS_EXIT" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$NS_EXIT" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ok "Created 5-netns dual-NAT WAN topology (vm_cli <-> vm_nat_a <-> vm_wan <-> vm_nat_b <-> vm_exit)"

# Load nftables masquerade on NAT A & NAT B
ip netns exec "$NS_NATA" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_na_wan" counter masquerade
    }
}
EOF
ip netns exec "$NS_NATB" nft -f - <<'EOF'
table inet nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "veth_nb_wan" counter masquerade
    }
}
EOF
ok "Loaded nftables masquerade on vm_nat_a and vm_nat_b"

# Apply weak-network impairment on vm_wan (delay 40ms 10ms loss 3%)
ip netns exec "$NS_WAN" tc qdisc add dev veth_wan_b root netem delay 40ms 10ms loss 3%
ok "Applied tc netem delay 40ms 10ms loss 3% on vm_wan/veth_wan_b"

# Simulate OpenClash/fw4 tables + load REAL veilmesh-fw4.sh & openclash-bypass-hook.sh on vm_exit
ip netns exec "$NS_EXIT" nft -f - <<'EOF'
table inet openclash {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        ip daddr 127.0.0.0/8 return
    }
    chain output {
        type route hook output priority mangle; policy accept;
        ip daddr 127.0.0.0/8 return
    }
}
table inet fw4 {
    chain openclash {
        type filter hook prerouting priority mangle + 1; policy accept;
        ip daddr 192.168.0.0/16 return
    }
    chain openclash_output {
        type route hook output priority mangle + 1; policy accept;
        ip daddr 192.168.0.0/16 return
    }
    chain openclash_mangle_output {
        type route hook output priority mangle + 2; policy accept;
        ip daddr 192.168.0.0/16 return
    }
}
EOF
ip netns exec "$NS_EXIT" "$FW4" up vm0 0x564d openwrt-passthrough --mesh-cidr-v4 10.196.0.0/16
ip netns exec "$NS_EXIT" "$HOOK" 0x564d vm0
ok "Loaded veilmesh-fw4.sh + openclash-bypass-hook.sh on vm_exit alongside simulated OpenClash"

# Start simulated public WAN HTTP target on vm_wan:8080 (both 198.51.100.1 & 203.0.113.1)
ip netns exec "$NS_WAN" "$WORK_DIR/wan_http" 8080 >"$WORK_DIR/wan_http.log" 2>&1 &
HTTP_PID=$!

# Start real veilmesh-rendezvous on vm_wan (TCP:8443 + DualPortReflector UDP:3478,3479)
# Use a local TLS decoy on 127.0.0.1:18443 as StealthTLS fallback
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$WORK_DIR/decoy.key" \
    -out "$WORK_DIR/decoy.crt" \
    -days 1 -subj "/CN=decoy.local" >/dev/null 2>&1
ip netns exec "$NS_WAN" openssl s_server \
    -accept 127.0.0.1:18443 \
    -cert "$WORK_DIR/decoy.crt" \
    -key "$WORK_DIR/decoy.key" \
    -www -quiet >"$WORK_DIR/decoy.log" 2>&1 &
DECOY_PID=$!
sleep 0.3

RDV_SHORT_ID="766d73686f727431"
RDV_SNI="www.microsoft.com"
if [ -n "${VEILMESH_RDV_KEY:-}" ]; then
    ip netns exec "$NS_WAN" env NO_COLOR=1 "$RDV_BIN" \
        --listen 0.0.0.0:8443 \
        --fallback 127.0.0.1:18443 \
        --server-key "$VEILMESH_RDV_KEY" \
        --short-id "$RDV_SHORT_ID" \
        --reflector-ports 3478,3479 \
        >"$WORK_DIR/rdv.log" 2>&1 &
else
    ip netns exec "$NS_WAN" env NO_COLOR=1 "$RDV_BIN" \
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
    fail "Failed to capture server_pub from veilmesh-rendezvous"
    cat "$WORK_DIR/rdv.log" >&2 || true
    exit 1
fi
ok "Started real veilmesh-rendezvous on vm_wan (198.51.100.1:8443, UDP 3478,3479)"

# Generate Ed25519-signed shared InviteUri
if [ -n "${VEILMESH_JOIN_URI:-}" ]; then
    JOIN_URI="$VEILMESH_JOIN_URI"
    ok "Using VEILMESH_JOIN_URI from environment"
else
    NODE_BIN="$(find_node || true)"
    if [ -z "$NODE_BIN" ]; then
        fail "node not found to sign InviteUri"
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
  network_name: "netns-loop",
  server_pubkey: process.argv[5],
  sni: process.argv[6],
  network_key: nk,
});
process.stdout.write(mod.encodeInviteUri(invite));
EOF
    GEN_MJS_ARG="$(to_node_path "$GEN_MJS" "$NODE_BIN")"
    JOIN_URI="$("$NODE_BIN" "$GEN_MJS_ARG" "$CRYPTO_MJS" "198.51.100.1:8443" "$RDV_SHORT_ID" "$SERVER_PUB" "$RDV_SNI" | tr -d '\r\n')"
    if printf '%s' "$JOIN_URI" | grep -q '^veilmesh://join?'; then
        ok "Generated Ed25519-signed shared veilmesh://join?... URI"
    else
        fail "Failed to generate InviteUri"
        exit 1
    fi
fi

# Start real veilmesh-daemon on vm_exit and vm_cli (ZERO --peer!)
# vm_exit connects via vm_wan's B-side interface IP (203.0.113.1:8443) so UDP STUN replies match vm_nat_b conntrack
mkdir -p "$WORK_DIR/data_cli" "$WORK_DIR/data_exit"
ip netns exec "$NS_EXIT" env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
    --listen-udp 0.0.0.0:41820 \
    --api-listen 127.0.0.1:18920 \
    --data-dir "$WORK_DIR/data_exit" \
    --tun-name vm0 \
    --tun-mode auto \
    --exit-mode openwrt-passthrough \
    --so-mark 0x564D \
    --mesh-cidr-v4 10.196.0.0/16 \
    --join-uri "$JOIN_URI" \
    --rendezvous 203.0.113.1:8443 \
    --reflector-ports 3478,3479 \
    >"$WORK_DIR/exit.log" 2>&1 &
EXIT_PID=$!

ip netns exec "$NS_CLI" env RUST_LOG=info,node_daemon::rendezvous_client=debug "$DAEMON_BIN" \
    --listen-udp 0.0.0.0:41821 \
    --api-listen 127.0.0.1:18921 \
    --data-dir "$WORK_DIR/data_cli" \
    --tun-name vm0 \
    --tun-mode auto \
    --so-mark 0x564D \
    --mesh-cidr-v4 10.196.0.0/16 \
    --join-uri "$JOIN_URI" \
    --reflector-ports 3478,3479 \
    >"$WORK_DIR/cli.log" 2>&1 &
CLI_PID=$!

# 1. Wait for zero-peer auto STUN + StealthTLS v2 + VMP1 hole-punch + ObfUDP v2 session
SESS_OK=0
ST_CLI=""
ST_EXIT=""
i=0
while [ "$i" -lt 60 ]; do
    ST_CLI="$(ip netns exec "$NS_CLI" curl -sf --max-time 2 http://127.0.0.1:18921/api/status 2>/dev/null || true)"
    ST_EXIT="$(ip netns exec "$NS_EXIT" curl -sf --max-time 2 http://127.0.0.1:18920/api/status 2>/dev/null || true)"
    if printf '%s' "$ST_CLI" | grep -qE '"active_sessions":[1-9]' && printf '%s' "$ST_EXIT" | grep -qE '"active_sessions":[1-9]'; then
        SESS_OK=1
        break
    fi
    sleep 0.5
    i=$((i + 1))
done

if [ "$SESS_OK" -eq 1 ]; then
    ok "Zero --peer dual-NAT auto-discovery + VMP1 hole-punch + ObfUDP v2 session established"
else
    fail "Dual-NAT zero --peer session failed to establish within 30s"
    info "vm_wan rdv log tail:"
    tail -n 20 "$WORK_DIR/rdv.log" >&2 || true
    info "vm_cli status: $ST_CLI"
    info "vm_exit status: $ST_EXIT"
    info "vm_cli log tail:"
    tail -n 25 "$WORK_DIR/cli.log" >&2 || true
    info "vm_exit log tail:"
    tail -n 25 "$WORK_DIR/exit.log" >&2 || true
    info "vm_nat_a nft:"
    ip netns exec "$NS_NATA" nft list table inet nat >&2 || true
    info "vm_nat_b nft:"
    ip netns exec "$NS_NATB" nft list table inet nat >&2 || true
    exit 1
fi

EXIT_NODE_ID="$(printf '%s' "$ST_EXIT" | grep -oE '"node_id":"[0-9a-f]{64}"' | head -n 1 | cut -d'"' -f4 || true)"
EXIT_VIP="$(printf '%s' "$ST_EXIT" | grep -oE '"virtual_ipv4":"[^"]+"' | head -n 1 | cut -d'"' -f4 || true)"
CLI_VIP="$(printf '%s' "$ST_CLI" | grep -oE '"virtual_ipv4":"[^"]+"' | head -n 1 | cut -d'"' -f4 || true)"
info "vm_cli virtual_ipv4=$CLI_VIP | vm_exit virtual_ipv4=$EXIT_VIP | exit_node_id=${EXIT_NODE_ID%"${EXIT_NODE_ID#????????????????}"}..."

# 2. Check NAT masquerade counters on BOTH vm_nat_a and vm_nat_b (proves real NAT traversal)
NATA_NFT="$(ip netns exec "$NS_NATA" nft list table inet nat)"
NATB_NFT="$(ip netns exec "$NS_NATB" nft list table inet nat)"
if printf '%s' "$NATA_NFT" | grep -qE 'packets [1-9][0-9]*' && printf '%s' "$NATB_NFT" | grep -qE 'packets [1-9][0-9]*'; then
    ok "Both NAT gateways actively translated tunnel/STUN packets"
else
    fail "Expected non-zero NAT masquerade counters on both NATs"
fi

# 3. Real cross-netns ICMP ping over ObfUDP v2 under 40ms/10ms/3% loss netem
PING_OUT="$(ip netns exec "$NS_CLI" ping -c 15 -W 2 -i 0.15 "$EXIT_VIP" 2>&1 || true)"
printf '%s\n' "$PING_OUT" | tail -n 3 | sed 's/^/  /'
RCVD="$(printf '%s' "$PING_OUT" | grep -oE '[0-9]+ received' | awk '{print $1}' || echo 0)"
if [ "$RCVD" -ge 10 ]; then
    ok "Cross-netns ICMP over ObfUDP v2 under 3% loss netem: $RCVD/15 received"
else
    fail "Cross-netns ICMP under netem degraded/failed: $RCVD/15 received"
fi

# 4. Call POST /api/client/exit on vm_cli
EXIT_RESP="$(ip netns exec "$NS_CLI" curl -s -w '\n%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    -d "{\"exit_node_id\":\"$EXIT_NODE_ID\"}" \
    http://127.0.0.1:18921/api/client/exit 2>&1 || true)"
EXIT_CODE="$(printf '%s' "$EXIT_RESP" | tail -n 1)"
if [ "$EXIT_CODE" = "200" ]; then
    ok "POST /api/client/exit returned 200 OK"
else
    fail "POST /api/client/exit returned HTTP $EXIT_CODE: $EXIT_RESP"
fi

# 5. Real HTTP request from vm_cli -> 203.0.113.1:8080 (vm_wan target) routed through vm_exit's vm0
#    Using an explicit host route via vm0 with src=$CLI_VIP verifies the real data-plane exit forwarding path
#    end-to-end AND we verify vm_wan sees src=203.0.113.2 (vm_nat_b / vm_exit side), NOT 198.51.100.2 (vm_nat_a)!
ip netns exec "$NS_CLI" ip route replace 203.0.113.1/32 dev vm0 src "$CLI_VIP"
# Ensure vm_exit has forward policy allow + rp_filter=0 on vm0
ip netns exec "$NS_EXIT" sysctl -w net.ipv4.conf.vm0.rp_filter=0 >/dev/null 2>&1 || true

HTTP_OUT="$(ip netns exec "$NS_CLI" curl -sS -v --max-time 6 http://203.0.113.1:8080/ 2>&1 || true)"
info "HTTP via vm_exit response: $HTTP_OUT"
if printf '%s' "$HTTP_OUT" | grep -q 'VEILMESH_WAN_TARGET_OK src=203.0.113.2'; then
    ok "Real HTTP traversed vm_cli -> vm0 (ObfUDP v2) -> vm_exit (masquerade) -> vm_nat_b (203.0.113.2) -> vm_wan:8080"
elif printf '%s' "$HTTP_OUT" | grep -q 'VEILMESH_WAN_TARGET_OK'; then
    fail "HTTP reached vm_wan target, but NOT via vm_exit (got: $HTTP_OUT)"
else
    info "vm_exit sysctl ip_forward=$(ip netns exec "$NS_EXIT" cat /proc/sys/net/ipv4/ip_forward) rp_all=$(ip netns exec "$NS_EXIT" cat /proc/sys/net/ipv4/conf/all/rp_filter) rp_vm0=$(ip netns exec "$NS_EXIT" cat /proc/sys/net/ipv4/conf/vm0/rp_filter) rp_exit=$(ip netns exec "$NS_EXIT" cat /proc/sys/net/ipv4/conf/veth_exit/rp_filter)"
    info "wan_http.log:"
    cat "$WORK_DIR/wan_http.log" >&2 || true
    info "vm_exit nft inet veilmesh (with masquerade check):"
    ip netns exec "$NS_EXIT" nft list table inet veilmesh >&2 || true
    info "vm_cli status after exit:"
    ip netns exec "$NS_CLI" curl -sf --max-time 2 http://127.0.0.1:18921/api/status >&2 || true
    echo "" >&2
    info "vm_cli exit route:"
    ip netns exec "$NS_CLI" ip route get 203.0.113.1 >&2 || true
    info "vm_cli tail (filtered):"
    grep -iE 'exit|route|no peer|drop|forward|warn|error' "$WORK_DIR/cli.log" | tail -n 15 >&2 || true
    info "vm_exit tail (filtered):"
    grep -iE 'exit|route|no peer|drop|forward|warn|error' "$WORK_DIR/exit.log" | tail -n 15 >&2 || true
    info "wan_http test from vm_exit directly:"
    ip netns exec "$NS_EXIT" curl -sS --max-time 3 http://203.0.113.1:8080/ >&2 || true
    fail "HTTP via vm_exit failed (got: '$HTTP_OUT')"
fi
ip netns exec "$NS_CLI" ip route del 203.0.113.1/32 dev vm0 >/dev/null 2>&1 || true

# 6. Verify session stability after netem + exit HTTP traffic (no disconnect)
ST_CLI_AFTER="$(ip netns exec "$NS_CLI" curl -sf --max-time 2 http://127.0.0.1:18921/api/status 2>/dev/null || true)"
ST_EXIT_AFTER="$(ip netns exec "$NS_EXIT" curl -sf --max-time 2 http://127.0.0.1:18920/api/status 2>/dev/null || true)"
if printf '%s' "$ST_CLI_AFTER" | grep -qE '"active_sessions":[1-9]' && printf '%s' "$ST_EXIT_AFTER" | grep -qE '"active_sessions":[1-9]'; then
    ok "Session remained active after 3% loss netem + exit HTTP workload"
else
    fail "Session dropped after netem + HTTP workload"
fi

# 7. Clean shutdown + verify nftables/route cleanup with zero residue
kill_pid "$CLI_PID"; CLI_PID=""
kill_pid "$EXIT_PID"; EXIT_PID=""
ip netns exec "$NS_EXIT" "$FW4" down
if ip netns exec "$NS_EXIT" nft list table inet veilmesh >/dev/null 2>&1; then
    fail "table inet veilmesh still present after veilmesh-fw4.sh down"
else
    ok "table inet veilmesh atomically removed on teardown"
fi

if ip netns exec "$NS_EXIT" nft list table inet openclash >/dev/null 2>&1 \
   && ip netns exec "$NS_EXIT" nft list table inet fw4 >/dev/null 2>&1; then
    ok "Simulated table inet openclash and table inet fw4 preserved intact"
else
    fail "Simulated OpenClash/fw4 tables were damaged on teardown"
fi

if ip netns exec "$NS_EXIT" ip link show vm0 >/dev/null 2>&1 \
   || ip netns exec "$NS_CLI" ip link show vm0 >/dev/null 2>&1; then
    fail "Lingering vm0 TUN interface found after daemon exit"
else
    ok "vm0 TUN interfaces cleanly removed on daemon exit"
fi

# Note: kill_pid handles rendezvous + wan_http in trap cleanup
printf 'SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
