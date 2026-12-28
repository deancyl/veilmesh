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
ip netns exec "$NS" sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
ok "Isolated netns '$NS' created with dummy vm0 (100.64.0.1/24), wan0 (192.0.2.1/24), all.rp_filter=0"

# 2. Load realistic simulated table inet openclash AND table inet fw4 (including v6 OpenClash chains)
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
    chain openclash_output_v6 {
        type route hook output priority mangle + 2; policy accept;
        ip6 daddr ::1/128 return
    }
    chain openclash_mangle_output_v6 {
        type route hook output priority mangle + 3; policy accept;
        ip6 daddr fe80::/10 return
    }
}
EOF

if ip netns exec "$NS" nft -f "$TMP_DIR/sim-openclash.nft"; then
    ok "Loaded simulated table inet openclash and table inet fw4 (with v6 chains) into real kernel nft"
else
    fail "Failed to load simulated OpenClash tables"
    exit 1
fi

# 3. Run UNMODIFIED veilmesh-fw4.sh up (no fib->pkttype substitution!)
if UP_ERR="$(ip netns exec "$NS" "$FW4" up vm0 0x564d openwrt-passthrough 2>&1)"; then
    ok "veilmesh-fw4.sh up vm0 0x564d openwrt-passthrough exited 0 (UNMODIFIED)"
else
    fail "Unmodified veilmesh-fw4.sh up failed on kernel $(uname -r): $UP_ERR"
    exit 1
fi

# 4. Run UNMODIFIED openclash-bypass-hook.sh (twice to verify idempotency)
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

# 4b. Verify net.ipv4.conf.all.rp_filter stayed 0 (N3) while vm0.rp_filter became 2
ALL_RP="$(ip netns exec "$NS" cat /proc/sys/net/ipv4/conf/all/rp_filter)"
VM0_RP="$(ip netns exec "$NS" cat /proc/sys/net/ipv4/conf/vm0/rp_filter)"
if [ "$ALL_RP" = "0" ]; then
    ok "net.ipv4.conf.all.rp_filter remained 0 (N3 fixed)"
else
    fail "Expected all.rp_filter=0, got $ALL_RP (N3 regression!)"
fi
if [ "$VM0_RP" = "2" ]; then
    ok "net.ipv4.conf.vm0.rp_filter set to 2"
else
    fail "Expected vm0.rp_filter=2, got $VM0_RP"
fi

# 5. Verify meta mark 0x564d return appears in OpenClash v4 & v6 chains (exact count = 1)
for spec in \
    "inet:openclash:prerouting" \
    "inet:openclash:output" \
    "inet:fw4:openclash" \
    "inet:fw4:openclash_output" \
    "inet:fw4:openclash_output_v6" \
    "inet:fw4:openclash_mangle_output_v6"; do
    fam="$(printf '%s' "$spec" | cut -d: -f1)"
    tbl="$(printf '%s' "$spec" | cut -d: -f2)"
    chn="$(printf '%s' "$spec" | cut -d: -f3)"
    out="$(ip netns exec "$NS" nft list chain "$fam" "$tbl" "$chn")"
    cnt="$(printf '%s\n' "$out" | grep -ciE 'meta mark 0x0*564d return' || true)"
    if [ "$cnt" -eq 1 ]; then
        ok "$fam $tbl $chn has exactly 1 'meta mark 0x564d return' rule"
    else
        fail "Expected 1 bypass rule in $fam $tbl $chn, found $cnt"
        printf '%s\n' "$out" >&2
    fi
done

# 6. Verify table inet veilmesh contains iifname "vm0" scoped masquerade & maxseg size set rt mtu
VM_TABLE="$(ip netns exec "$NS" nft list table inet veilmesh)"
if printf '%s\n' "$VM_TABLE" | grep -q 'iifname "vm0".*masquerade'; then
    ok "table inet veilmesh scopes masquerade to iifname \"vm0\" (N2 Tailscale safe)"
else
    fail "table inet veilmesh masquerade missing iifname \"vm0\" guard!"
    printf '%s\n' "$VM_TABLE" >&2
fi

if printf '%s\n' "$VM_TABLE" | grep -q 'maxseg size set rt mtu'; then
    ok "table inet veilmesh contains TCP MSS clamp (maxseg size set rt mtu)"
else
    fail "table inet veilmesh missing maxseg size set rt mtu rule"
fi

# 6b. Test install_custom_hook_block / remove_custom_hook_block preserving Tailscale + exit 0
MOCK_HOOK="$TMP_DIR/openclash_custom_firewall_rules.sh"
cat <<'EOF' > "$MOCK_HOOK"
#!/bin/sh
# Existing Tailscale custom rule (MUST be preserved)
iptables -I FORWARD -i tailscale0 -j ACCEPT
nft insert rule inet fw4 openclash ip saddr 100.84.6.74/32 return comment "tailscale"
exit 0
EOF
chmod 0755 "$MOCK_HOOK"

"$HOOK" --install-hook "$MOCK_HOOK" 0x564d vm0
"$HOOK" --install-hook "$MOCK_HOOK" 0x564d vm0
BEGIN_CNT="$(grep -c '^# BEGIN VEILMESH BYPASS$' "$MOCK_HOOK" || true)"
TAILSCALE_OK="$(grep -c '100.84.6.74/32' "$MOCK_HOOK" || true)"
BEGIN_LINE="$(grep -n '^# BEGIN VEILMESH BYPASS$' "$MOCK_HOOK" | cut -d: -f1)"
EXIT_LINE="$(grep -n '^exit 0$' "$MOCK_HOOK" | tail -n 1 | cut -d: -f1)"
if [ "$BEGIN_CNT" -eq 1 ] && [ "$TAILSCALE_OK" -eq 1 ] && [ "$BEGIN_LINE" -lt "$EXIT_LINE" ]; then
    ok "install_custom_hook_block is idempotent, preserves Tailscale rules, and inserts before exit 0"
else
    fail "install_custom_hook_block assertion failed (begin_cnt=$BEGIN_CNT tailscale=$TAILSCALE_OK begin=$BEGIN_LINE exit=$EXIT_LINE)"
    cat "$MOCK_HOOK" >&2
fi

"$HOOK" --remove-hook "$MOCK_HOOK"
AFTER_VM="$(grep -c 'VEILMESH BYPASS' "$MOCK_HOOK" || true)"
AFTER_TS="$(grep -c '100.84.6.74/32' "$MOCK_HOOK" || true)"
AFTER_EXIT="$(grep -c '^exit 0$' "$MOCK_HOOK" || true)"
if [ "$AFTER_VM" -eq 0 ] && [ "$AFTER_TS" -eq 1 ] && [ "$AFTER_EXIT" -eq 1 ]; then
    ok "remove_custom_hook_block removes VeilMesh block while preserving Tailscale and exit 0"
else
    fail "remove_custom_hook_block assertion failed (vm=$AFTER_VM ts=$AFTER_TS exit=$AFTER_EXIT)"
    cat "$MOCK_HOOK" >&2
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
