#!/bin/sh
# VeilMesh OpenClash custom firewall bypass hook (POSIX /bin/sh)
# Install or source from: /etc/openclash/custom/openclash_custom_firewall_rules.sh
#
# In nftables, `accept`/`return` inside `table inet veilmesh` CANNOT bypass base chains in
# `table inet openclash` (or PassWall / HomeProxy). This hook injects
# `meta mark <so_mark> return` at the top of OpenClash's own chains so VeilMesh's encrypted
# transport sockets never enter TPROXY / REDIRECT / TUN loops.
#
# Usage:
#   openclash-bypass-hook.sh [so_mark] [tun_iface] [--dry-run]

set -eu

SO_MARK="${SO_MARK:-0x564D}"
TUN_IFACE="${TUN_IFACE:-vm0}"
COMMENT="veilmesh-so-mark-bypass"
DRY_RUN=0
POS=0

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        *)
            POS=$((POS + 1))
            if [ "$POS" -eq 1 ]; then
                SO_MARK="$arg"
            elif [ "$POS" -eq 2 ]; then
                TUN_IFACE="$arg"
            fi
            ;;
    esac
done

# Relax reverse-path filtering for asymmetric Mesh/TUN return paths and ensure IP forwarding.
if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] sysctl -w net.ipv4.ip_forward=1\n'
    printf '[dry-run] sysctl -w net.ipv4.conf.all.rp_filter=2\n'
    printf '[dry-run] sysctl -w net.ipv4.conf.%s.rp_filter=2\n' "$TUN_IFACE"
elif command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null 2>&1 || true
    if [ -e "/proc/sys/net/ipv4/conf/$TUN_IFACE/rp_filter" ]; then
        sysctl -w "net.ipv4.conf.$TUN_IFACE.rp_filter=2" >/dev/null 2>&1 || true
    fi
fi

# Check OpenClash routing_mark alignment if uci is available.
if command -v uci >/dev/null 2>&1; then
    OC_MARK="$(uci -q get openclash.config.routing_mark || true)"
    if [ -n "$OC_MARK" ] && [ "$OC_MARK" != "$SO_MARK" ]; then
        echo "note: OpenClash routing_mark=$OC_MARK differs from VeilMesh so_mark=$SO_MARK; injecting explicit return rules."
    fi
fi

inject_top_return() {
    table="$1"
    chain="$2"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] nft insert rule %s %s meta mark %s return comment "%s"\n' \
            "$table" "$chain" "$SO_MARK" "$COMMENT"
        return 0
    fi
    nft list chain "$table" "$chain" >/dev/null 2>&1 || return 0
    if nft list chain "$table" "$chain" 2>/dev/null | grep -q "$COMMENT"; then
        return 0
    fi
    nft insert rule "$table" "$chain" meta mark "$SO_MARK" return comment "$COMMENT" || true
}

if [ "$DRY_RUN" -eq 1 ] || command -v nft >/dev/null 2>&1; then
    # OpenClash chains inside inet fw4 (OpenWrt 23.05 / 24.10 default)
    for chain in openclash openclash_mangle openclash_output openclash_mangle_output openclash_divert openclash_upnp; do
        inject_top_return "inet fw4" "$chain"
    done
    # Standalone OpenClash nftables table (some OpenClash builds/modes)
    for chain in prerouting output mangle_prerouting mangle_output nat_output; do
        inject_top_return "inet openclash" "$chain"
    done
else
    echo "warn: nft command not found; OpenClash bypass hook skipped." >&2
fi
