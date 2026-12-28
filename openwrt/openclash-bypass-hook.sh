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
#   openclash-bypass-hook.sh --install-hook <custom_rules_path> [so_mark] [tun_iface]
#   openclash-bypass-hook.sh --remove-hook <custom_rules_path>

set -eu

SCRIPT_PATH="$0"
SO_MARK="${SO_MARK:-0x564D}"
TUN_IFACE="${TUN_IFACE:-vm0}"
COMMENT="veilmesh-so-mark-bypass"
BEGIN_MARKER="# BEGIN VEILMESH BYPASS"
END_MARKER="# END VEILMESH BYPASS"
DRY_RUN=0
ACTION="run"
HOOK_PATH=""
POS=0

remove_custom_hook_block() {
    target="$1"
    if [ ! -f "$target" ]; then
        return 0
    fi
    tmp="$(mktemp "${target}.XXXXXX")"
    awk -v begin="$BEGIN_MARKER" -v end="$END_MARKER" '
        $0 == begin { skip = 1; next }
        $0 == end { skip = 0; next }
        !skip { print }
    ' "$target" > "$tmp"
    mv "$tmp" "$target"
}

install_custom_hook_block() {
    target="$1"
    mark="${2:-$SO_MARK}"
    tun="${3:-$TUN_IFACE}"
    hook_bin="/usr/libexec/veilmesh/openclash-bypass-hook.sh"
    if [ ! -f "$hook_bin" ] && [ -f "$SCRIPT_PATH" ]; then
        hook_bin="$SCRIPT_PATH"
    fi

    block_file="$(mktemp /tmp/vm-hook-block.XXXXXX)"
    cat > "$block_file" <<EOF
${BEGIN_MARKER}
if [ -x "${hook_bin}" ]; then
    "${hook_bin}" "${mark}" "${tun}" || true
fi
${END_MARKER}
EOF

    target_dir="$(dirname "$target")"
    [ -d "$target_dir" ] || mkdir -p "$target_dir"

    if [ ! -f "$target" ]; then
        {
            printf '#!/bin/sh\n'
            cat "$block_file"
            printf 'exit 0\n'
        } > "$target"
        chmod 0755 "$target"
        rm -f "$block_file"
        return 0
    fi

    # Strip any previous VeilMesh block while preserving all other custom rules (e.g. Tailscale).
    cleaned="$(mktemp "${target}.clean.XXXXXX")"
    awk -v begin="$BEGIN_MARKER" -v end="$END_MARKER" '
        $0 == begin { skip = 1; next }
        $0 == end { skip = 0; next }
        !skip { print }
    ' "$target" > "$cleaned"

    # Insert block strictly before the last `exit 0` line if present; otherwise append at end.
    out_tmp="$(mktemp "${target}.out.XXXXXX")"
    last_exit="$(awk '/^[[:space:]]*exit[[:space:]]+0([[:space:]]|$)/ { n = NR } END { print n + 0 }' "$cleaned")"
    if [ "$last_exit" -gt 0 ]; then
        awk -v target_line="$last_exit" -v bfile="$block_file" '
            NR == target_line {
                while ((getline bline < bfile) > 0) print bline
                close(bfile)
            }
            { print }
        ' "$cleaned" > "$out_tmp"
    else
        cat "$cleaned" "$block_file" > "$out_tmp"
    fi

    if [ -r "$target" ] && [ -x "$target" ]; then
        chmod 0755 "$out_tmp"
    fi
    mv "$out_tmp" "$target"
    rm -f "$cleaned" "$block_file"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --install-hook)
            ACTION="install_hook"
            HOOK_PATH="${2:-}"
            shift 2
            ;;
        --remove-hook)
            ACTION="remove_hook"
            HOOK_PATH="${2:-}"
            shift 2
            ;;
        *)
            POS=$((POS + 1))
            if [ "$POS" -eq 1 ]; then
                SO_MARK="$1"
            elif [ "$POS" -eq 2 ]; then
                TUN_IFACE="$1"
            fi
            shift
            ;;
    esac
done

case "$ACTION" in
    install_hook)
        [ -n "$HOOK_PATH" ] || { echo "error: --install-hook requires a file path" >&2; exit 2; }
        install_custom_hook_block "$HOOK_PATH" "$SO_MARK" "$TUN_IFACE"
        exit 0
        ;;
    remove_hook)
        [ -n "$HOOK_PATH" ] || { echo "error: --remove-hook requires a file path" >&2; exit 2; }
        remove_custom_hook_block "$HOOK_PATH"
        exit 0
        ;;
esac

# Relax reverse-path filtering on the TUN interface only (do NOT tighten all.rp_filter=0 hosts).
if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] sysctl -w net.ipv4.ip_forward=1\n'
    printf '[dry-run] sysctl -w net.ipv4.conf.%s.rp_filter=2\n' "$TUN_IFACE"
elif command -v sysctl >/dev/null 2>&1; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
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
    family="$1"
    table="$2"
    chain="$3"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '[dry-run] nft insert rule %s %s %s meta mark %s return comment "%s"\n' \
            "$family" "$table" "$chain" "$SO_MARK" "$COMMENT"
        return 0
    fi
    nft list chain "$family" "$table" "$chain" >/dev/null 2>&1 || return 0
    if nft list chain "$family" "$table" "$chain" 2>/dev/null | grep -q "$COMMENT"; then
        return 0
    fi
    nft insert rule "$family" "$table" "$chain" meta mark "$SO_MARK" return comment "$COMMENT" || true
}

if [ "$DRY_RUN" -eq 1 ] || command -v nft >/dev/null 2>&1; then
    # OpenClash chains inside inet fw4 (OpenWrt 23.05 / 24.10 default)
    for chain in openclash openclash_mangle openclash_output openclash_mangle_output openclash_output_v6 openclash_mangle_output_v6 openclash_divert openclash_upnp; do
        inject_top_return "inet" "fw4" "$chain"
    done
    # Standalone OpenClash nftables table (some OpenClash builds/modes)
    for chain in prerouting output mangle_prerouting mangle_output nat_output; do
        inject_top_return "inet" "openclash" "$chain"
    done
else
    echo "warn: nft command not found; OpenClash bypass hook skipped." >&2
fi
