#!/bin/sh
# VeilMesh VPS Rendezvous Read-Only Doctor Script (POSIX /bin/sh)
# Checks architecture, systemd service status, listening TCP/UDP ports,
# NTP time synchronization, co-located service port conflicts, and prints
# plain-Chinese guidance for copying server_pub & short_id into Panel Web.

set -u

SERVICE_NAME="${VEILMESH_SERVICE:-veilmesh-rendezvous.service}"
TCP_PORT="${VEILMESH_TCP_PORT:-8443}"
UDP_PORT_1="${VEILMESH_UDP_PORT_1:-3478}"
UDP_PORT_2="${VEILMESH_UDP_PORT_2:-3479}"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

say_section() {
    printf '\n=== %s ===\n' "$1"
}

say_ok() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '[OK]   %s\n' "$1"
}

say_warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '[WARN] %s\n' "$1"
}

say_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '[FAIL] %s\n' "$1"
}

say_info() {
    printf '[INFO] %s\n' "$1"
}

printf 'VeilMesh VPS Doctor (Read-Only Diagnostics)\n'
printf 'Service: %s | Expected Ports: TCP/%s, UDP/%s, UDP/%s\n' \
    "$SERVICE_NAME" "$TCP_PORT" "$UDP_PORT_1" "$UDP_PORT_2"

# ---------------------------------------------------------------------------
# 1. Architecture & System Info
# ---------------------------------------------------------------------------
say_section "1. 系统与架构检查 (Architecture)"
ARCH="$(uname -m 2>/dev/null || echo unknown)"
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
say_info "内核/架构: ${OS_NAME} ${ARCH}"

case "$ARCH" in
    x86_64|amd64)
        say_ok "架构匹配静态二进制: veilmesh-rendezvous-x86_64-unknown-linux-musl"
        ;;
    aarch64|arm64)
        say_ok "架构匹配静态二进制: veilmesh-rendezvous-aarch64-unknown-linux-musl"
        ;;
    *)
        say_warn "检测到非标准架构 ($ARCH)，请确认使用对应目标编译的静态二进制"
        ;;
esac

if [ -r /etc/os-release ]; then
    PRETTY_OS="$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null)"
    [ -n "$PRETTY_OS" ] && say_info "发行版: $PRETTY_OS"
fi

# ---------------------------------------------------------------------------
# 2. systemd Service Status
# ---------------------------------------------------------------------------
say_section "2. 服务状态检查 ($SERVICE_NAME)"
SHORT_ID_FOUND=""
if command -v systemctl >/dev/null 2>&1; then
    ACTIVE_STATE="$(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
    ENABLED_STATE="$(systemctl is-enabled "$SERVICE_NAME" 2>/dev/null || true)"
    if [ "$ACTIVE_STATE" = "active" ]; then
        say_ok "$SERVICE_NAME 运行中 (active)"
    else
        say_fail "$SERVICE_NAME 未运行 (当前状态: ${ACTIVE_STATE:-unknown})；可查看: journalctl -u $SERVICE_NAME -n 50 --no-pager"
    fi

    if [ "$ENABLED_STATE" = "enabled" ]; then
        say_ok "$SERVICE_NAME 已开启开机自启 (enabled)"
    else
        say_warn "$SERVICE_NAME 未开启开机自启 (当前: ${ENABLED_STATE:-unknown})"
    fi

    UNIT_CMD="$(systemctl show -p ExecStart --value "$SERVICE_NAME" 2>/dev/null || true)"
    if [ -n "$UNIT_CMD" ]; then
        SHORT_ID_FOUND="$(printf '%s\n' "$UNIT_CMD" | sed -n 's/.*--short-id[= ]\([0-9a-fA-F]\{16\}\).*/\1/p' | head -n 1)"
        case "$UNIT_CMD" in
            *--server-key*)
                say_ok "启动参数已配置持久化 --server-key（密钥值已脱敏不展示）"
                ;;
            *)
                say_warn "启动参数未发现 --server-key，重启后将生成临时公钥；建议持久化服务端私钥"
                ;;
        esac
        if [ -n "$SHORT_ID_FOUND" ]; then
            say_ok "已读取到 --short-id: $SHORT_ID_FOUND"
        else
            say_info "启动参数未显式指定 --short-id，将使用默认值: 766d73686f727431"
        fi
    fi
else
    say_warn "未检测到 systemctl，跳过 systemd 检查（请用 ps 手动确认 rendezvous-server 进程）"
fi

# ---------------------------------------------------------------------------
# 3. Listening Ports Check (TCP 8443 + UDP 3478/3479)
# ---------------------------------------------------------------------------
say_section "3. 监听端口检查 (TCP $TCP_PORT / UDP $UDP_PORT_1, $UDP_PORT_2)"
SOCK_LIST=""
if command -v ss >/dev/null 2>&1; then
    SOCK_LIST="$(ss -H -tulnp 2>/dev/null || ss -H -tuln 2>/dev/null || true)"
elif command -v netstat >/dev/null 2>&1; then
    SOCK_LIST="$(netstat -tulnp 2>/dev/null || netstat -tuln 2>/dev/null || true)"
else
    say_warn "未找到 ss 或 netstat，无法检查监听端口"
fi

check_port() {
    PROTO="$1"
    PORT="$2"
    DESC="$3"
    if [ -z "$SOCK_LIST" ]; then
        say_warn "跳过 ${PROTO}/${PORT} (${DESC}) 检查：无端口探测工具"
        return
    fi
    MATCHES="$(printf '%s\n' "$SOCK_LIST" | awk -v p="$PROTO" -v port=":$PORT" '
        tolower($1) ~ ("^" p) {
            for (i = 2; i <= NF; i++) {
                if ($i ~ (port "$") || $i ~ (port "[^0-9]")) {
                    print $0
                    break
                }
            }
        }
    ')"
    if [ -n "$MATCHES" ]; then
        say_ok "${PROTO}/${PORT} (${DESC}) 正在监听"
        printf '%s\n' "$MATCHES" | sed 's/^/       /'
    else
        say_fail "${PROTO}/${PORT} (${DESC}) 未在监听！请检查服务参数及防火墙放行规则"
    fi
}

check_port "tcp" "$TCP_PORT" "StealthTLS Rendezvous"
check_port "udp" "$UDP_PORT_1" "Dual-Port NAT Reflector #1"
check_port "udp" "$UDP_PORT_2" "Dual-Port NAT Reflector #2"

# ---------------------------------------------------------------------------
# 4. NTP Time Sync Check
# ---------------------------------------------------------------------------
say_section "4. 时钟与 NTP 同步检查"
NTP_OK=0
if command -v timedatectl >/dev/null 2>&1; then
    SYNC_VAL="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    if [ "$SYNC_VAL" = "yes" ]; then
        say_ok "系统时钟已通过 NTP 同步 (NTPSynchronized=yes)"
        NTP_OK=1
    elif [ -n "$SYNC_VAL" ]; then
        say_warn "系统时钟未完成 NTP 同步 (NTPSynchronized=$SYNC_VAL)；StealthTLS 重放窗口对时间漂移敏感，建议启用 systemd-timesyncd 或 chrony"
        NTP_OK=1
    fi
fi

if [ "$NTP_OK" -eq 0 ] && command -v chronyc >/dev/null 2>&1; then
    if chronyc tracking >/dev/null 2>&1; then
        say_ok "chronyc 正在同步时钟"
        NTP_OK=1
    fi
fi

if [ "$NTP_OK" -eq 0 ]; then
    say_info "当前 UTC 时间: $(date -u '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null || echo unknown)（未能自动读取 NTP 状态，请确认与标准时间偏差小于 30 秒）"
fi

# ---------------------------------------------------------------------------
# 5. Co-located Services & Port Conflict Check
# ---------------------------------------------------------------------------
say_section "5. 同机共存服务冲突检查 (EasyTier / Caddy / nginx / v2ray)"
for SVC in easytier caddy nginx v2ray xray; do
    RUNNING=""
    if command -v pgrep >/dev/null 2>&1; then
        RUNNING="$(pgrep -fa "$SVC" 2>/dev/null | grep -v "vps-doctor.sh" || true)"
    else
        RUNNING="$(ps aux 2>/dev/null | grep -i "$SVC" | grep -v grep | grep -v "vps-doctor.sh" || true)"
    fi

    if [ -n "$RUNNING" ]; then
        CONFLICT=""
        if [ -n "$SOCK_LIST" ]; then
            CONFLICT="$(printf '%s\n' "$SOCK_LIST" | grep -i "$SVC" | grep -E ":(${TCP_PORT}|${UDP_PORT_1}|${UDP_PORT_2})([^0-9]|$)" || true)"
        fi
        if [ -n "$CONFLICT" ]; then
            say_fail "发现共存服务 ${SVC} 占用了 VeilMesh 端口 (${TCP_PORT}/${UDP_PORT_1}/${UDP_PORT_2})："
            printf '%s\n' "$CONFLICT" | sed 's/^/       /'
        else
            say_ok "检测到共存服务 ${SVC} 运行中，未与 VeilMesh 端口 (${TCP_PORT}/${UDP_PORT_1}/${UDP_PORT_2}) 冲突"
        fi
    else
        say_info "未检测到 ${SVC} 进程"
    fi
done

# ---------------------------------------------------------------------------
# 6. Plain-Chinese Panel Web Setup Guidance
# ---------------------------------------------------------------------------
say_section "6. 填写到 Panel Web 的操作指引 (中文说明)"
cat <<EOF
将本 VPS 接入 VeilMesh 管理面板（Panel Web）时，只需填写以下信息：
  1) Rendezvous 地址: <本机公网IP或域名>:${TCP_PORT}
  2) Reflector 端口:  ${UDP_PORT_1},${UDP_PORT_2}（需在云厂商安全组放行 UDP ${UDP_PORT_1} 和 ${UDP_PORT_2}，以及 TCP ${TCP_PORT}）
  3) server_pub (64位十六进制公钥):
     - 若启动日志包含公钥，可执行:
       journalctl -u ${SERVICE_NAME} --no-pager | grep -E 'server_pub' | tail -n 5
     - 注意：Panel Web 只需要公开的 server_pub，切勿将 --server-key 私钥填进面板或分享给他人！
  4) short_id (16位十六进制短标识):
     - 当前检测值: ${SHORT_ID_FOUND:-766d73686f727431 (若未自定义则使用默认值)}
     - 需与客户端/路由器的 short_id 保持完全一致。
  5) 填写完成并在路由器 Panel Web 生成邀请链接 (veilmesh://join?...) 后，Windows / 手机客户端一键粘贴即可零配置入网。
EOF

say_section "诊断汇总"
printf '通过(OK)=%d  警告(WARN)=%d  失败(FAIL)=%d\n' "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
if [ "$FAIL_COUNT" -gt 0 ]; then
    exit 1
fi
exit 0
