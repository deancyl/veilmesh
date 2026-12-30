#!/bin/sh
# POSIX /bin/sh helper for OpenWrt 23.05/24.10 fw4 (nftables) atomic setup/teardown/doctor.
# Ensures coexistence with OpenClash (Fake-IP / Redir-Host / TUN), PassWall, and HomeProxy.
#
# IMPORTANT: In nftables, `accept`/`return` inside `table inet veilmesh` CANNOT bypass base
# chains in `table inet openclash`. Use `openclash-bypass-hook.sh` in
# `/etc/openclash/custom/openclash_custom_firewall_rules.sh` or align SO_MARK with OpenClash's
# `routing_mark`.
#
# Usage:
#   veilmesh-fw4.sh {up|setup} [tun_iface] [so_mark] [exit_mode] [--mesh-cidr-v4 <cidr>] [--exclude-lan-cidr <cidr>] [--dry-run]
#   veilmesh-fw4.sh {down|teardown} [--dry-run]
#   veilmesh-fw4.sh doctor [tun_iface] [so_mark] [--mesh-cidr-v4 <cidr>] [--dry-run]
#   veilmesh-fw4.sh wan-recheck [tun_iface] [so_mark] [exit_mode] [--mesh-cidr-v4 <cidr>] [--exclude-lan-cidr <cidr>] [--dry-run]

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ACTION="${1:-}"
DRY_RUN=0
TABLE="veilmesh"
MESH_CIDR_V4="${MESH_CIDR_V4:-10.196.0.0/16}"
EXCLUDE_LAN_CIDRS="${EXCLUDE_LAN_CIDRS:-}"
POS1=""
POS2=""
POS3=""
IDX=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --mesh-cidr-v4)
            MESH_CIDR_V4="${2:-$MESH_CIDR_V4}"
            shift 2
            ;;
        --mesh-cidr-v4=*)
            MESH_CIDR_V4="${1#--mesh-cidr-v4=}"
            shift
            ;;
        --exclude-lan-cidr)
            if [ -n "${2:-}" ]; then
                EXCLUDE_LAN_CIDRS="${EXCLUDE_LAN_CIDRS:+${EXCLUDE_LAN_CIDRS} }${2}"
            fi
            shift 2
            ;;
        --exclude-lan-cidr=*)
            ex_val="${1#--exclude-lan-cidr=}"
            if [ -n "$ex_val" ]; then
                EXCLUDE_LAN_CIDRS="${EXCLUDE_LAN_CIDRS:+${EXCLUDE_LAN_CIDRS} }${ex_val}"
            fi
            shift
            ;;
        *)
            IDX=$((IDX + 1))
            if [ "$IDX" -eq 2 ]; then
                POS1="$1"
            elif [ "$IDX" -eq 3 ]; then
                POS2="$1"
            elif [ "$IDX" -eq 4 ]; then
                POS3="$1"
            fi
            shift
            ;;
    esac
done

generate_ruleset() {
    tun="$1"
    mark="$2"
    mode="$3"
    cidr_v4="${4:-$MESH_CIDR_V4}"
    exclude_cidrs="${5:-$EXCLUDE_LAN_CIDRS}"
    exclude_rules=""
    if [ -n "$exclude_cidrs" ]; then
        for ex_cidr in $exclude_cidrs; do
            case "$ex_cidr" in
                *:*)
                    exclude_rules="${exclude_rules}
        ip6 daddr ${ex_cidr} return"
                    ;;
                *)
                    exclude_rules="${exclude_rules}
        ip daddr ${ex_cidr} return"
                    ;;
            esac
        done
    fi
    cat <<EOF
#!/usr/sbin/nft -f
# VeilMesh OpenWrt fw4 (nftables) coexistence ruleset
# exit_mode:    ${mode}
# so_mark:      ${mark}
# mesh_cidr_v4: ${cidr_v4}
# exclude_lan:  ${exclude_cidrs:-none}
#
# Cross-table note: install openclash-bypass-hook.sh into
# /etc/openclash/custom/openclash_custom_firewall_rules.sh or align so_mark with
# OpenClash routing_mark to bypass table inet openclash base chains.
table inet ${TABLE} {
    chain prerouting_bypass {
        type filter hook prerouting priority mangle - 10; policy accept;
        meta mark ${mark} return
        meta pkttype { host, broadcast, multicast } return
        ip daddr { 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } return
        ip6 daddr { ::1/128, fe80::/10, fc00::/7 } return${exclude_rules}
    }

    chain output_bypass {
        type route hook output priority mangle - 10; policy accept;
        meta mark ${mark} return
    }

    chain forward {
        type filter hook forward priority filter - 5; policy accept;
        # Clamp TCP MSS to path MTU BEFORE accepting so SYN packets are rewritten.
        iifname "${tun}" tcp flags syn tcp option maxseg size set rt mtu
        oifname "${tun}" tcp flags syn tcp option maxseg size set rt mtu
        iifname "${tun}" accept
        oifname "${tun}" ct state established,related accept
    }

    chain postrouting {
        type nat hook postrouting priority srcnat - 5; policy accept;
        meta mark ${mark} return
        iifname "${tun}" ip saddr ${cidr_v4} oifname != "${tun}" masquerade
        iifname "${tun}" ip6 saddr fd00::/8 oifname != "${tun}" masquerade
        meta pkttype { host, broadcast, multicast } return
    }
}
EOF
}

apply_sysctls() {
    tun="$1"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '# [dry-run] sysctl -w net.ipv4.ip_forward=1\n'
        printf '# [dry-run] sysctl -w net.ipv4.conf.%s.rp_filter=2\n' "$tun"
        return 0
    fi
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
        if [ -e "/proc/sys/net/ipv4/conf/$tun/rp_filter" ]; then
            sysctl -w "net.ipv4.conf.$tun.rp_filter=2" >/dev/null 2>&1 || true
        fi
    fi
}

check_lan_zone_reminder() {
    tun="$1"
    if command -v uci >/dev/null 2>&1; then
        if ! uci show firewall 2>/dev/null | grep -E '\.(device|network)=' | grep -qw "$tun"; then
            echo "# note: ${tun} is not in UCI firewall lan zone." >&2
            echo "#   uci add_list firewall.@zone[0].device='${tun}' && uci commit firewall && /etc/init.d/firewall reload" >&2
        fi
    fi
}

check_openclash_alignment() {
    mark="$1"
    if command -v uci >/dev/null 2>&1 && [ -f /etc/config/openclash ]; then
        oc_mark="$(uci -q get openclash.config.routing_mark || true)"
        if [ -n "$oc_mark" ] && [ "$oc_mark" != "$mark" ]; then
            echo "# note: OpenClash routing_mark=${oc_mark} differs from VeilMesh so_mark=${mark}." >&2
            echo "#   Install ${SCRIPT_DIR}/openclash-bypass-hook.sh into /etc/openclash/custom/openclash_custom_firewall_rules.sh" >&2
        fi
    fi
}

run_doctor() {
    tun="$1"
    mark="$2"
    echo "VeilMesh OpenWrt fw4/OpenClash doctor (tun=${tun}, so_mark=${mark}, dry_run=${DRY_RUN})"
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[skipped] fw4/nft check (dry-run)"
        echo "[skipped] OpenClash mode check (dry-run)"
        echo "[skipped] OpenClash routing_mark alignment check (dry-run)"
        echo "[skipped] firewall lan zone check for ${tun} (dry-run)"
        echo "[skipped] net.ipv4.conf.${tun}.rp_filter check (dry-run)"
        echo "[skipped] net.ipv4.ip_forward check (dry-run)"
        echo "[skipped] dnsmasq localservice check (dry-run)"
        return 0
    fi

    if command -v nft >/dev/null 2>&1; then
        echo "[ok] nft available: $(nft --version)"
    else
        echo "[fail] nft not found (requires OpenWrt fw4)"
    fi

    if [ -f /etc/config/openclash ]; then
        en_mode="$(uci -q get openclash.config.en_mode || true)"
        oc_mark="$(uci -q get openclash.config.routing_mark || true)"
        echo "[ok] OpenClash detected (en_mode=${en_mode:-unknown})"
        if [ -n "$oc_mark" ] && [ "$oc_mark" = "$mark" ]; then
            echo "[ok] OpenClash routing_mark=${oc_mark} matches so_mark=${mark}"
        else
            echo "[warn] OpenClash routing_mark=${oc_mark:-unset} != so_mark=${mark}; install openclash-bypass-hook.sh"
        fi
    else
        echo "[skipped] OpenClash not installed"
    fi

    if command -v uci >/dev/null 2>&1; then
        if uci show firewall 2>/dev/null | grep -E '\.(device|network)=' | grep -qw "$tun"; then
            echo "[ok] ${tun} found in UCI firewall zone"
        else
            echo "[warn] ${tun} not found in UCI firewall lan zone"
        fi
        ls_val="$(uci -q get dhcp.@dnsmasq[0].localservice || true)"
        if [ "$ls_val" = "1" ]; then
            echo "[warn] dhcp.@dnsmasq[0].localservice=1 may drop DNS queries from ${MESH_CIDR_V4}"
        elif [ "$ls_val" = "0" ]; then
            echo "[ok] dhcp.@dnsmasq[0].localservice=0"
        else
            echo "[skipped] dhcp.@dnsmasq[0].localservice not set"
        fi
    fi

    if [ -r "/proc/sys/net/ipv4/conf/${tun}/rp_filter" ]; then
        rp="$(cat "/proc/sys/net/ipv4/conf/${tun}/rp_filter")"
        if [ "$rp" = "2" ] || [ "$rp" = "0" ]; then
            echo "[ok] net.ipv4.conf.${tun}.rp_filter=${rp}"
        else
            echo "[warn] net.ipv4.conf.${tun}.rp_filter=${rp} (recommend 2)"
        fi
    else
        echo "[skipped] /proc/sys/net/ipv4/conf/${tun}/rp_filter not present"
    fi

    if [ -r /proc/sys/net/ipv4/ip_forward ]; then
        fwd="$(cat /proc/sys/net/ipv4/ip_forward)"
        if [ "$fwd" = "1" ]; then
            echo "[ok] net.ipv4.ip_forward=1"
        else
            echo "[fail] net.ipv4.ip_forward=${fwd} (recommend 1)"
        fi
    else
        echo "[skipped] /proc/sys/net/ipv4/ip_forward not present"
    fi
}

mark_hex_regex() {
    m="$(printf '%s' "$1" | sed -e 's/^0[xX]//' -e 's/^0*//')"
    [ -n "$m" ] || m="0"
    printf 'meta mark 0x0*%s return' "$m"
}

check_and_reapply_oc_bypass() {
    tun="$1"
    mark="$2"
    oc_regex="$(mark_hex_regex "$mark")"
    hook_bin="${SCRIPT_DIR}/openclash-bypass-hook.sh"
    comment="veilmesh-so-mark-bypass"
    checked=0
    missing=0

    # Check inet fw4 openclash_output if present
    if nft list chain inet fw4 openclash_output >/dev/null 2>&1; then
        checked=$((checked + 1))
        if nft list chain inet fw4 openclash_output 2>/dev/null | grep -qiE "$oc_regex"; then
            echo "[ok] inet fw4 openclash_output bypass rule present (mark=${mark})"
        else
            missing=$((missing + 1))
            if [ -x "$hook_bin" ]; then
                "$hook_bin" "$mark" "$tun" >/dev/null 2>&1 || true
            else
                nft insert rule inet fw4 openclash_output meta mark "$mark" return comment "$comment" || true
            fi
            echo "[reapplied] inet fw4 openclash_output bypass rule inserted (mark=${mark})"
        fi
    fi

    # Check standalone table inet openclash output chain if present
    if nft list table inet openclash >/dev/null 2>&1; then
        if nft list chain inet openclash output >/dev/null 2>&1; then
            checked=$((checked + 1))
            if nft list chain inet openclash output 2>/dev/null | grep -qiE "$oc_regex"; then
                echo "[ok] inet openclash output bypass rule present (mark=${mark})"
            else
                missing=$((missing + 1))
                if [ -x "$hook_bin" ]; then
                    "$hook_bin" "$mark" "$tun" >/dev/null 2>&1 || true
                else
                    nft insert rule inet openclash output meta mark "$mark" return comment "$comment" || true
                fi
                echo "[reapplied] inet openclash output bypass rule inserted (mark=${mark})"
            fi
        fi
    fi

    if [ "$checked" -eq 0 ]; then
        echo "[skipped] no OpenClash output chain detected (fw4 openclash_output / inet openclash)"
    fi
}

run_wan_recheck() {
    tun="$1"
    mark="$2"
    mode="$3"
    rules="$(generate_ruleset "$tun" "$mark" "$mode" "$MESH_CIDR_V4" "$EXCLUDE_LAN_CIDRS")"

    if [ "$DRY_RUN" -eq 1 ]; then
        printf '# [dry-run] wan-recheck (tun=%s, so_mark=%s, exit_mode=%s, mesh_cidr_v4=%s, exclude_lan=%s)\n' \
            "$tun" "$mark" "$mode" "$MESH_CIDR_V4" "${EXCLUDE_LAN_CIDRS:-none}"
        printf '# [dry-run] verify table inet %s exists (and exclude_lan rules present); atomically re-apply if missing\n' "$TABLE"
        printf '# [dry-run] verify openclash_output bypass rule (meta mark %s return) if inet fw4 openclash_output or table inet openclash exists\n' "$mark"
        printf '# [dry-run] unrelated chains, Tailscale, and OpenClash rules will NOT be flushed\n'
        apply_sysctls "$tun"
        printf '%s\n' "$rules"
        return 0
    fi

    command -v nft >/dev/null 2>&1 || {
        echo "error: nft command not found (requires OpenWrt fw4)" >&2
        exit 1
    }

    need_reapply=0
    table_exists=0
    if nft list table inet "$TABLE" >/dev/null 2>&1; then
        table_exists=1
        if [ -n "$EXCLUDE_LAN_CIDRS" ]; then
            bypass_dump="$(nft list chain inet "$TABLE" prerouting_bypass 2>/dev/null || true)"
            for ex_cidr in $EXCLUDE_LAN_CIDRS; do
                if ! printf '%s\n' "$bypass_dump" | grep -qF "$ex_cidr"; then
                    need_reapply=1
                    break
                fi
            done
        fi
    else
        need_reapply=1
    fi

    if [ "$need_reapply" -eq 1 ]; then
        apply_sysctls "$tun"
        if [ "$table_exists" -eq 1 ]; then
            printf 'delete table inet %s\n%s\n' "$TABLE" "$rules" | nft -f -
        else
            printf '%s\n' "$rules" | nft -f -
        fi
        echo "[reapplied] table inet ${TABLE} atomically restored (tun=${tun}, so_mark=${mark})"
    else
        echo "[ok] table inet ${TABLE} present and up to date"
    fi

    check_and_reapply_oc_bypass "$tun" "$mark"
}

case "$ACTION" in
    up|setup)
        TUN_IFACE="${POS1:-vm0}"
        SO_MARK="${POS2:-0x564D}"
        EXIT_MODE="${POS3:-openwrt-passthrough}"

        RULES="$(generate_ruleset "$TUN_IFACE" "$SO_MARK" "$EXIT_MODE")"
        if [ "$DRY_RUN" -eq 1 ]; then
            apply_sysctls "$TUN_IFACE"
            printf '%s\n' "$RULES"
            exit 0
        fi
        command -v nft >/dev/null 2>&1 || {
            echo "error: nft command not found (requires OpenWrt fw4)" >&2
            exit 1
        }
        apply_sysctls "$TUN_IFACE"
        check_lan_zone_reminder "$TUN_IFACE"
        check_openclash_alignment "$SO_MARK"
        if nft list table inet "$TABLE" >/dev/null 2>&1; then
            printf 'delete table inet %s\n%s\n' "$TABLE" "$RULES" | nft -f -
        else
            printf '%s\n' "$RULES" | nft -f -
        fi
        ;;
    down|teardown)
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
    doctor)
        TUN_IFACE="${POS1:-vm0}"
        SO_MARK="${POS2:-0x564D}"
        run_doctor "$TUN_IFACE" "$SO_MARK"
        ;;
    wan-recheck)
        TUN_IFACE="${POS1:-vm0}"
        SO_MARK="${POS2:-0x564D}"
        EXIT_MODE="${POS3:-openwrt-passthrough}"
        run_wan_recheck "$TUN_IFACE" "$SO_MARK" "$EXIT_MODE"
        ;;
    *)
        echo "Usage: $0 {up|setup [tun_iface] [so_mark] [exit_mode] | down|teardown | doctor [tun_iface] [so_mark] | wan-recheck [tun_iface] [so_mark] [exit_mode]} [--mesh-cidr-v4 <cidr>] [--exclude-lan-cidr <cidr>] [--dry-run]" >&2
        exit 2
        ;;
esac
