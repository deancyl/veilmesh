#!/bin/sh
# VeilMesh Real Linux Kernel Sandbox Test: nftables + OpenClash coexistence
# Runs inside WSL2 Debian (root) using an isolated network namespace.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FW4_SRC="$REPO_ROOT/openwrt/veilmesh-fw4.sh"
HOOK_SRC="$REPO_ROOT/openwrt/openclash-bypass-hook.sh"

NS="vm_openwrt_sim"
TMP_DIR="$(mktemp -d /tmp/vm-nft-sandbox.XXXXXX)"
PASS=0
FAIL=0

cleanup() {
    ip netns del "$NS" >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

ok() {
    PASS=$((PASS + 1))
    printf '[PASS] %s\n' "$1"
}

fail() {
    FAIL=$((FAIL + 1))
    printf '[FAIL] %s\n' "$1" >&2
}

printf '=== VeilMesh nftables + OpenClash Kernel Sandbox ===\n'
printf 'Kernel: %s\n' "$(uname -r)"
printf 'nft:    %s\n' "$(nft --version)"

# Prepare executable copies (report if CRLF was present in repo scripts)
for pair in "veilmesh-fw4.sh:$FW4_SRC" "openclash-bypass-hook.sh:$HOOK_SRC"; do
    name="${pair%%:*}"
    src="${pair#*:}"
    if [ ! -f "$src" ]; then
        fail "Missing source script: $src"
        exit 1
    fi
    if LC_ALL=C grep -q "$(printf '\r')" "$src"; then
        printf '[WARN] CRLF line endings detected in %s (stripping for sandbox exec)\n' "$src"
        tr -d '\r' < "$src" > "$TMP_DIR/$name"
    else
        cp "$src" "$TMP_DIR/$name"
    fi
    chmod +x "$TMP_DIR/$name"
done

FW4="$TMP_DIR/veilmesh-fw4.sh"
HOOK="$TMP_DIR/openclash-bypass-hook.sh"

# 1. Create isolated network namespace with dummy vm0 and wan0
ip netns del "$NS" >/dev/null 2>&1 || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip link add vm0 type dummy
ip netns exec "$NS" ip addr add 100.64.0.1/24 dev vm0
ip netns exec "$NS" ip link set vm0 up
ip netns exec "$NS" ip link add wan0 type dummy
ip netns exec "$NS" ip addr add 192.0.2.1/24 dev wan0
ip netns exec "$NS" ip link set wan0 up
ok "Isolated netns '$NS' created with dummy vm0 (100.64.0.1/24) and wan0 (192.0.2.1/24)"

# 2. Load realistic simulated table inet openclash AND table inet fw4 (OpenClash chains)
cat <<'EOF' > "$TMP_DIR/sim-openclash.nft"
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
}
EOF

if ip netns exec "$NS" nft -f "$TMP_DIR/sim-openclash.nft"; then
    ok "Loaded simulated table inet openclash and table inet fw4 into real kernel nft"
else
    fail "Failed to load simulated OpenClash tables"
    exit 1
fi

# 3. Run real veilmesh-fw4.sh up (unmodified)
UP_ERR=""
if UP_ERR="$(ip netns exec "$NS" "$FW4" up vm0 0x564d openwrt-passthrough 2>&1)"; then
    ok "veilmesh-fw4.sh up vm0 0x564d openwrt-passthrough exited 0 (unmodified)"
else
    printf '[WARN] Unmodified veilmesh-fw4.sh up failed on kernel %s:\n%s\n' "$(uname -r)" "$UP_ERR"
    # Diagnose whether failure is specifically missing CONFIG_NFT_FIB_INET / CONFIG_NFT_FIB_IPV6 in WSL2
    ip netns exec "$NS" "$FW4" up vm0 0x564d openwrt-passthrough --dry-run | grep -v '^# \[dry-run\]' > "$TMP_DIR/vm-raw.nft"
    RAW_CHECK="$(ip netns exec "$NS" nft -c -f "$TMP_DIR/vm-raw.nft" 2>&1 || true)"
    printf '[DIAG] nft -c -f diagnostic:\n%s\n' "$RAW_CHECK"
    # Diagnose against raw ruleset (note: when another inet table exists, nftables v1.1.3
    # may print a misleading "did you mean table 'openclash'" on missing nft_fib_inet)
    if printf '%s\n' "$RAW_CHECK" | grep -qE 'fib daddr type|No such file or directory'; then
        if grep -q 'fib daddr type' "$TMP_DIR/vm-raw.nft"; then
            printf '[WARN] Kernel lacks nft_fib_inet/ipv6 (WSL2 CONFIG_NFT_FIB_IPV6 is not set). Substituting meta pkttype for fib daddr type to verify remaining rules...\n'
            sed 's/fib daddr type { local, broadcast, multicast } return/meta pkttype { host, broadcast, multicast } return/g' "$TMP_DIR/vm-raw.nft" > "$TMP_DIR/vm-compat.nft"
            if ip netns exec "$NS" nft -f "$TMP_DIR/vm-compat.nft"; then
                ok "All remaining veilmesh-fw4.sh rules (MSS clamp, masquerade, IPv6, bypass) loaded cleanly into real kernel nft (meta pkttype compat)"
            else
                fail "Even with meta pkttype instead of fib daddr type, veilmesh-fw4.sh ruleset failed in real kernel nft"
                exit 1
            fi
        else
            fail "veilmesh-fw4.sh up failed for an unexpected reason"
            exit 1
        fi
    else
        fail "veilmesh-fw4.sh up failed for an unexpected reason"
        exit 1
    fi
fi

# 4. Run real openclash-bypass-hook.sh (twice to verify idempotency)
if ip netns exec "$NS" "$HOOK" 0x564d vm0; then
    ok "openclash-bypass-hook.sh 0x564d vm0 exited 0 (first run)"
else
    fail "openclash-bypass-hook.sh first run failed"
fi

if ip netns exec "$NS" "$HOOK" 0x564d vm0; then
    ok "openclash-bypass-hook.sh 0x564d vm0 exited 0 (second run / idempotency)"
else
    fail "openclash-bypass-hook.sh second run failed"
fi

# 5. Verify meta mark 0x564d return appears in OpenClash chains (and only once per chain)
OC_PRE_OUT="$(ip netns exec "$NS" nft list chain inet openclash prerouting)"
OC_PRE_COUNT="$(printf '%s\n' "$OC_PRE_OUT" | grep -ciE 'meta mark 0x0*564d return' || true)"
if [ "$OC_PRE_COUNT" -eq 1 ]; then
    ok "inet openclash prerouting has exactly 1 'meta mark 0x564d return' rule"
else
    fail "Expected 1 bypass rule in inet openclash prerouting, found $OC_PRE_COUNT"
    printf '%s\n' "$OC_PRE_OUT" >&2
fi

OC_OUT_OUT="$(ip netns exec "$NS" nft list chain inet openclash output)"
OC_OUT_COUNT="$(printf '%s\n' "$OC_OUT_OUT" | grep -ciE 'meta mark 0x0*564d return' || true)"
if [ "$OC_OUT_COUNT" -eq 1 ]; then
    ok "inet openclash output has exactly 1 'meta mark 0x564d return' rule"
else
    fail "Expected 1 bypass rule in inet openclash output, found $OC_OUT_COUNT"
    printf '%s\n' "$OC_OUT_OUT" >&2
fi

FW4_OC_OUT="$(ip netns exec "$NS" nft list chain inet fw4 openclash)"
FW4_OC_COUNT="$(printf '%s\n' "$FW4_OC_OUT" | grep -ciE 'meta mark 0x0*564d return' || true)"
if [ "$FW4_OC_COUNT" -eq 1 ]; then
    ok "inet fw4 openclash has exactly 1 'meta mark 0x564d return' rule"
else
    fail "Expected 1 bypass rule in inet fw4 openclash, found $FW4_OC_COUNT"
    printf '%s\n' "$FW4_OC_OUT" >&2
fi

# 6. Verify table inet veilmesh contains masquerade & maxseg size set rt mtu
VM_TABLE="$(ip netns exec "$NS" nft list table inet veilmesh)"
if printf '%s\n' "$VM_TABLE" | grep -q 'masquerade'; then
    ok "table inet veilmesh contains masquerade rule"
else
    fail "table inet veilmesh missing masquerade rule"
fi

if printf '%s\n' "$VM_TABLE" | grep -q 'maxseg size set rt mtu'; then
    ok "table inet veilmesh contains TCP MSS clamp (maxseg size set rt mtu)"
else
    fail "table inet veilmesh missing maxseg size set rt mtu rule"
fi

# 7. Run veilmesh-fw4.sh doctor inside netns
DOC_OUT="$(ip netns exec "$NS" "$FW4" doctor vm0 0x564d)"
if printf '%s\n' "$DOC_OUT" | grep -q '\[ok\] nft available'; then
    ok "veilmesh-fw4.sh doctor detected real kernel nft"
else
    fail "veilmesh-fw4.sh doctor did not report nft available"
    printf '%s\n' "$DOC_OUT" >&2
fi

# 8. Run veilmesh-fw4.sh down and verify atomic delete leaves openclash intact
if ip netns exec "$NS" "$FW4" down; then
    ok "veilmesh-fw4.sh down exited 0"
else
    fail "veilmesh-fw4.sh down failed"
fi

if ip netns exec "$NS" nft list table inet veilmesh >/dev/null 2>&1; then
    fail "table inet veilmesh still exists after down!"
else
    ok "table inet veilmesh atomically deleted"
fi

if ip netns exec "$NS" nft list table inet openclash >/dev/null 2>&1; then
    ok "table inet openclash remains intact after veilmesh-fw4.sh down"
else
    fail "table inet openclash was unexpectedly deleted!"
fi

if ip netns exec "$NS" nft list table inet fw4 >/dev/null 2>&1; then
    ok "table inet fw4 remains intact after veilmesh-fw4.sh down"
else
    fail "table inet fw4 was unexpectedly deleted!"
fi

printf 'SUMMARY: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
