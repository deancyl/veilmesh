#!/bin/sh
# POSIX /bin/sh helper for OpenWrt fw4 (nftables) atomic setup/teardown.
# Ensures coexistence with OpenClash / PassWall / HomeProxy via SO_MARK bypass.
#
# Usage:
#   veilmesh-fw4.sh setup [tun_iface] [so_mark] [exit_mode] [--dry-run]
#   veilmesh-fw4.sh teardown [--dry-run]

set -eu

ACTION="${1:-}"
DRY_RUN=0
TABLE="veilmesh"

for arg in "$@"; do
    if [ "$arg" = "--dry-run" ]; then
        DRY_RUN=1
    fi
done

generate_ruleset() {
    local tun="$1"
    local mark="$2"
    local mode="$3"
    cat <<EOF
#!/usr/sbin/nft -f
# VeilMesh OpenWrt fw4 (nftables) coexistence ruleset
# exit_mode: ${mode}
# so_mark:   ${mark}
table inet ${TABLE} {
    chain prerouting_bypass {
        type filter hook prerouting priority mangle - 10; policy accept;
        meta mark ${mark} return
        fib daddr type { local, broadcast, multicast } return
    }

    chain output_bypass {
        type route hook output priority mangle - 10; policy accept;
        meta mark ${mark} return
    }

    chain forward {
        type filter hook forward priority filter - 5; policy accept;
        iifname "${tun}" accept
        oifname "${tun}" ct state established,related accept
        iifname "${tun}" tcp flags syn tcp option maxseg size set rt mtu
        oifname "${tun}" tcp flags syn tcp option maxseg size set rt mtu
    }

    chain postrouting {
        type nat hook postrouting priority srcnat - 5; policy accept;
        fib daddr type { local, broadcast, multicast } return
        meta mark ${mark} return
        ip saddr 100.64.0.0/10 oifname != "${tun}" masquerade
        ip6 saddr fd00::/8 oifname != "${tun}" masquerade
    }
}
EOF
}

case "$ACTION" in
    setup)
        TUN_IFACE="${2:-vm0}"
        SO_MARK="${3:-0x564D}"
        EXIT_MODE="${4:-openwrt-passthrough}"
        [ "$TUN_IFACE" = "--dry-run" ] && TUN_IFACE="vm0"
        [ "$SO_MARK" = "--dry-run" ] && SO_MARK="0x564D"
        [ "$EXIT_MODE" = "--dry-run" ] && EXIT_MODE="openwrt-passthrough"

        RULES="$(generate_ruleset "$TUN_IFACE" "$SO_MARK" "$EXIT_MODE")"
        if [ "$DRY_RUN" -eq 1 ]; then
            printf '%s\n' "$RULES"
            exit 0
        fi
        command -v nft >/dev/null 2>&1 || {
            echo "error: nft command not found (requires OpenWrt fw4)" >&2
            exit 1
        }
        TMP_FILE="$(mktemp /tmp/veilmesh-fw4.XXXXXX.nft)"
        trap 'rm -f "$TMP_FILE"' EXIT
        printf '%s\n' "$RULES" > "$TMP_FILE"
        nft delete table inet "$TABLE" >/dev/null 2>&1 || true
        nft -f "$TMP_FILE"
        ;;
    teardown)
        if [ "$DRY_RUN" -eq 1 ]; then
            printf 'delete table inet %s\n' "$TABLE"
            exit 0
        fi
        command -v nft >/dev/null 2>&1 || {
            echo "error: nft command not found (requires OpenWrt fw4)" >&2
            exit 1
        }
        nft delete table inet "$TABLE" >/dev/null 2>&1 || true
        ;;
    *)
        echo "Usage: $0 {setup [tun_iface] [so_mark] [exit_mode] | teardown} [--dry-run]" >&2
        exit 2
        ;;
esac
