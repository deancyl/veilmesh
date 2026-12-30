# -*- coding: utf-8 -*-
"""VeilMesh Windows Qt client pure-stdlib API, codec, and daemon helper."""

from __future__ import annotations

import base64
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import unquote
from urllib.request import Request, urlopen

SHORT_CODE_PREFIX = "VM1-"
JOIN_URI_PREFIX = "veilmesh://join?"

SHORT_KEY_TO_URI: Dict[str, str] = {
    "n": "net",
    "k": "rk",
    "r": "rdv",
    "s": "sid",
    "e": "exp",
    "m": "name",
    "p": "spk",
    "i": "sni",
    "z": "nk",
    "g": "sig",
}
URI_KEY_TO_SHORT: Dict[str, str] = {v: k for k, v in SHORT_KEY_TO_URI.items()}

REQUIRED_JOIN_PARAMS: Tuple[str, ...] = ("net", "rk", "rdv", "sid", "exp", "sig")
ALLOWED_JOIN_PARAMS = frozenset(REQUIRED_JOIN_PARAMS + ("name", "spk", "sni", "nk"))

_HEX16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX4_RE = re.compile(r"^[0-9a-f]{4}$")
_CTRL_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")

CREATE_NO_WINDOW = 0x08000000

DEFAULT_COMPETING_TUN_HINT = (
    "检测到本机正在运行其他代理软件的虚拟网卡（如 Clash / Mihomo / sing-box 的 FakeIP TUN）。"
    "① 仅组网和平共存：只用内网互访时无需动原有代理；"
    "② 全流量走路由器出口：对方更精细路由（/3~/10 或 198.18.0.x）会覆盖 VeilMesh 出口路由，"
    "如需走家里路由器上网请先暂停其他代理的 TUN 模式。"
)


class ApiError(RuntimeError):
    """Structured HTTP/connection error returned by VeilMeshApiClient."""

    def __init__(self, message: str, status_code: Optional[int] = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges on Windows."""
    if sys.platform != "win32":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# CRC-16/CCITT-FALSE & VM1 short invite code codec
# Exact match with apps/panel-web/qrcode.mjs and apps/client-web/client.mjs
# ---------------------------------------------------------------------------


def crc16_ccitt(data: bytes) -> int:
    """Compute CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, xorout 0x0000)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= (byte & 0xFF) << 8
        for _ in range(8):
            if (crc & 0x8000) != 0:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


def _bytes_to_b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_to_bytes(text: str) -> bytes:
    if not isinstance(text, str) or not _B64URL_RE.match(text):
        raise ValueError("短邀请码 Base64URL 字符无效")
    pad_len = (4 - (len(text) % 4)) % 4
    if pad_len == 3:
        raise ValueError("短邀请码 Base64URL 长度非法")
    padded = text + ("=" * pad_len)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("短邀请码 Base64URL 解码失败") from exc


def encode_short_invite_code(join_uri: str) -> str:
    """Encode a `veilmesh://join?...` URI into `VM1-<base64url>-<4-hex-crc16>`."""
    if not isinstance(join_uri, str):
        raise ValueError("邀请链接必须是字符串")
    trimmed = join_uri.strip()
    if not trimmed.startswith(JOIN_URI_PREFIX):
        raise ValueError("仅支持将 veilmesh://join?... 邀请链接编码为短码")
    query = trimmed[len(JOIN_URI_PREFIX) :]
    if not query:
        raise ValueError("邀请链接缺少查询参数")

    compact: Dict[str, str] = {}
    for part in query.split("&"):
        if not part:
            raise ValueError("邀请链接包含空参数")
        eq = part.find("=")
        if eq == -1:
            raise ValueError(f"邀请链接参数缺少 '=': {part}")
        key = part[:eq]
        raw_val = part[eq + 1 :]
        if key not in ALLOWED_JOIN_PARAMS:
            raise ValueError(f"邀请链接包含未知参数: {key}")
        short_key = URI_KEY_TO_SHORT[key]
        if short_key in compact:
            raise ValueError(f"邀请链接包含重复参数: {key}")
        compact[short_key] = raw_val

    for req in REQUIRED_JOIN_PARAMS:
        short_key = URI_KEY_TO_SHORT[req]
        if short_key not in compact or not compact[short_key]:
            raise ValueError(f"邀请链接缺少必需参数: {req}")

    payload_bytes = json.dumps(compact, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload_b64 = _bytes_to_b64url(payload_bytes)
    crc_hex = f"{crc16_ccitt(payload_bytes):04x}"
    return f"{SHORT_CODE_PREFIX}{payload_b64}-{crc_hex}"


def decode_short_invite_code(code: str) -> str:
    """Decode `VM1-<base64url>-<4-hex-crc16>` back to `veilmesh://join?...` URI."""
    if not isinstance(code, str):
        raise ValueError("短邀请码必须是字符串")
    trimmed = code.strip()
    if not trimmed.startswith(SHORT_CODE_PREFIX):
        raise ValueError("短邀请码必须以 VM1- 开头")
    body = trimmed[len(SHORT_CODE_PREFIX) :]
    dash_idx = body.rfind("-")
    if dash_idx <= 0 or dash_idx != len(body) - 5:
        raise ValueError("短邀请码格式错误（应为 VM1-<内容>-<4位校验码>）")
    payload_b64 = body[:dash_idx]
    crc_hex = body[dash_idx + 1 :].lower()
    if not _HEX4_RE.match(crc_hex):
        raise ValueError("短邀请码校验位格式无效（应为 4 位十六进制）")

    payload_bytes = _b64url_to_bytes(payload_b64)
    actual_crc = f"{crc16_ccitt(payload_bytes):04x}"
    if actual_crc != crc_hex:
        raise ValueError(
            f"短邀请码校验失败：内容可能被截断或篡改（期望 {crc_hex}，实际 {actual_crc}）"
        )

    try:
        parsed = json.loads(payload_bytes.decode("utf-8", errors="strict"))
    except Exception as exc:
        raise ValueError("短邀请码内容无法解析为有效 JSON") from exc

    if not isinstance(parsed, dict):
        raise ValueError("短邀请码内部结构无效")

    pairs: List[str] = []
    seen = set()
    for short_key, raw_val in parsed.items():
        uri_key = SHORT_KEY_TO_URI.get(short_key)
        if not uri_key:
            raise ValueError(f"短邀请码包含未知字段: {short_key}")
        if not isinstance(raw_val, str):
            raise ValueError(f"短邀请码字段值必须是字符串: {uri_key}")
        if uri_key in seen:
            raise ValueError(f"短邀请码包含重复字段: {uri_key}")
        seen.add(uri_key)
        pairs.append(f"{uri_key}={raw_val}")

    for req in REQUIRED_JOIN_PARAMS:
        if req not in seen:
            raise ValueError(f"短邀请码缺少必需参数: {req}")

    return f"{JOIN_URI_PREFIX}{'&'.join(pairs)}"


def validate_join_uri(raw_uri: str) -> Dict[str, Any]:
    """Validate a `veilmesh://join?...` URI and return parsed fields."""
    if not isinstance(raw_uri, str):
        raise ValueError("邀请链接必须是字符串")
    trimmed = raw_uri.strip()
    if not trimmed.startswith(JOIN_URI_PREFIX):
        raise ValueError("邀请链接必须以 veilmesh://join? 开头")
    query = trimmed[len(JOIN_URI_PREFIX) :]
    if not query:
        raise ValueError("邀请链接缺少查询参数")

    params: Dict[str, str] = {}
    for part in query.split("&"):
        if not part:
            raise ValueError("邀请链接包含空参数")
        eq = part.find("=")
        if eq == -1:
            raise ValueError(f"参数缺少 '=': {part}")
        key = part[:eq]
        val = part[eq + 1 :]
        if key not in ALLOWED_JOIN_PARAMS:
            raise ValueError(f"未知参数: {key}")
        if key in params:
            raise ValueError(f"重复参数: {key}")
        params[key] = val

    for req in REQUIRED_JOIN_PARAMS:
        if req not in params or not params[req]:
            raise ValueError(f"缺少必需参数: {req}")

    if not _HEX64_RE.match(params["net"]):
        raise ValueError("参数 net 必须是 64 位十六进制")
    if not _HEX64_RE.match(params["rk"]):
        raise ValueError("参数 rk 必须是 64 位十六进制")
    if not _HEX16_RE.match(params["sid"]):
        raise ValueError("参数 sid 必须是 16 位十六进制")
    if not _HEX128_RE.match(params["sig"]):
        raise ValueError("参数 sig 必须是 128 位十六进制")
    if not params["exp"].isdigit():
        raise ValueError("参数 exp 必须是非负整数")
    if "spk" in params and not _HEX64_RE.match(params["spk"]):
        raise ValueError("参数 spk 必须是 64 位十六进制")
    if "nk" in params and not _HEX64_RE.match(params["nk"]):
        raise ValueError("参数 nk 必须是 64 位十六进制")

    sni: Optional[str] = None
    if "sni" in params:
        sni = unquote(params["sni"])
        if not sni or _CTRL_WS_RE.search(sni):
            raise ValueError("参数 sni 必须是非空且不含空白/控制字符的域名")

    return {
        "uri": trimmed,
        "network_id": params["net"].lower(),
        "root_pubkey": params["rk"].lower(),
        "rendezvous_addr": unquote(params["rdv"]),
        "short_id": params["sid"].lower(),
        "expiry_sec": int(params["exp"]),
        "network_name": unquote(params["name"]) if params.get("name") else None,
        "server_pubkey": params["spk"].lower() if params.get("spk") else None,
        "sni": sni,
        "network_key": params["nk"].lower() if params.get("nk") else None,
    }


def format_invite_preview(parsed: Dict[str, Any], now_sec: Optional[int] = None) -> Dict[str, Any]:
    """Format parsed join fields into plain-Chinese preview details."""
    if now_sec is None:
        now_sec = int(time.time())
    net_id = parsed.get("network_id") if isinstance(parsed.get("network_id"), str) else ""
    short_net = f"{net_id[:8]}…" if len(net_id) >= 8 else "未知"
    raw_name = parsed.get("network_name")
    network_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else f"未命名网络 ({short_net})"
    raw_rdv = parsed.get("rendezvous_addr")
    rendezvous_addr = raw_rdv.strip() if isinstance(raw_rdv, str) and raw_rdv.strip() else "未指定"
    raw_sni = parsed.get("sni")
    disguise_domain = (
        raw_sni.strip() if isinstance(raw_sni, str) and raw_sni.strip() else "未指定（将使用默认伪装）"
    )
    has_nk = bool(parsed.get("network_key"))
    has_spk = bool(parsed.get("server_pubkey"))

    exp = parsed.get("expiry_sec")
    is_expired = False
    expiry_label = "永不过期"
    if isinstance(exp, int) and exp > 0:
        is_expired = now_sec > exp
        formatted = datetime.fromtimestamp(exp).strftime("%Y/%m/%d %H:%M:%S")
        expiry_label = f"已过期（{formatted}）" if is_expired else f"{formatted} 前有效"

    zk_label = (
        "已包含真零知识密钥 (nk) · 打洞服务器不可见内网信息"
        if has_nk
        else "未包含独立 nk 密钥（将使用兼容派生密钥）"
    )
    spk_label = "已绑定服务器公钥 (spk) · 防中间人伪冒" if has_spk else "未绑定服务器公钥 (spk)"

    return {
        "network_name": network_name,
        "rendezvous_addr": rendezvous_addr,
        "disguise_domain": disguise_domain,
        "has_zero_knowledge_key": has_nk,
        "zero_knowledge_label": zk_label,
        "has_server_pubkey": has_spk,
        "server_auth_label": spk_label,
        "expiry_label": expiry_label,
        "is_expired": is_expired,
        "summary_text": (
            f"网络名称：{network_name}｜打洞 VPS：{rendezvous_addr}｜伪装域名：{disguise_domain}｜"
            f"零知识密钥：{'已启用 (含 nk)' if has_nk else '未启用'}｜有效期：{expiry_label}"
        ),
    }


def resolve_join_input(raw: str, now_sec: Optional[int] = None) -> Dict[str, Any]:
    """Resolve either `veilmesh://join?...` or `VM1-...` into validated join dict with preview."""
    if not isinstance(raw, str):
        raise ValueError("邀请链接或短邀请码必须是字符串")
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("请输入邀请链接（veilmesh://join?...）或短邀请码（VM1-...）")
    from_short_code = trimmed.startswith(SHORT_CODE_PREFIX)
    uri = decode_short_invite_code(trimmed) if from_short_code else trimmed
    parsed = validate_join_uri(uri)
    parsed["from_short_code"] = from_short_code
    parsed["preview"] = format_invite_preview(parsed, now_sec=now_sec)
    return parsed


# ---------------------------------------------------------------------------
# Path verdict, capability pills & competing-TUN coexistence formatting
# ---------------------------------------------------------------------------


def format_bytes(value: Any) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
        return "—"
    if value < 1024:
        return f"{round(value)} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KiB"
    if value < 1024 * 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MiB"
    return f"{value / (1024 * 1024 * 1024):.2f} GiB"


def _map_path_tier_label(path_tier: Any, relay_hops: int = 0) -> Optional[str]:
    if relay_hops > 0:
        return "国内中继"
    if not isinstance(path_tier, str):
        return None
    norm = path_tier.strip().lower()
    if not norm:
        return None
    if norm in ("lanphysical", "lan_physical", "lan"):
        return "局域网直连"
    if norm in (
        "directipv6",
        "direct_ipv6",
        "directpublicipv4",
        "direct_public_ipv4",
        "public_direct",
        "direct",
    ):
        return "公网直连"
    if norm in ("overlaycgnat", "overlay_cgnat", "overlay"):
        return "覆盖网"
    if norm in ("relay", "domestic_relay", "peer_relay", "peerrelay"):
        return "Peer 中继"
    return None


def _num_or_none(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def format_path_verdict(status_dict: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return plain-Chinese path verdict, anti-censorship pills, and TUN coexistence info."""
    raw = status_dict if isinstance(status_dict, dict) else {}
    peers = raw.get("peers") if isinstance(raw.get("peers"), list) else []
    active_peer = next(
        (p for p in peers if isinstance(p, dict) and p.get("online")),
        peers[0] if peers and isinstance(peers[0], dict) else None,
    )
    endpoints = (
        raw.get("active_peer_endpoints") if isinstance(raw.get("active_peer_endpoints"), list) else []
    )
    primary_ep = endpoints[0] if endpoints and isinstance(endpoints[0], dict) else None

    rtt_ms = _num_or_none(raw.get("rttMs"))
    if rtt_ms is None:
        rtt_ms = _num_or_none(raw.get("rtt_ms"))
    if rtt_ms is None and primary_ep:
        rtt_ms = _num_or_none(primary_ep.get("rtt_ms"))
    if rtt_ms is None:
        ewma = _num_or_none(raw.get("rtt_ewma_ms"))
        if ewma is not None and ewma > 0:
            rtt_ms = ewma
    if rtt_ms is None and active_peer:
        rtt_ms = _num_or_none(active_peer.get("rtt_ms"))

    relay_hops_f = _num_or_none(raw.get("relayHops"))
    if relay_hops_f is None:
        relay_hops_f = _num_or_none(raw.get("relay_hops"))
    if relay_hops_f is None and active_peer:
        relay_hops_f = _num_or_none(active_peer.get("relay_hops"))
    if relay_hops_f is None and active_peer:
        relay_hops_f = _num_or_none(active_peer.get("hops"))
    relay_hops = int(relay_hops_f) if relay_hops_f is not None else 0

    rtt_text = f"{round(rtt_ms)}ms" if rtt_ms is not None else "测速中"
    tier_label = _map_path_tier_label(
        (primary_ep.get("path_tier") if primary_ep else None) or raw.get("path_tier"),
        relay_hops,
    )

    if active_peer is None and primary_ep is None and rtt_ms is None:
        verdict = "尚未发现对端，请先粘贴邀请码入网或检查打洞服务"
        variant = "neutral"
    elif relay_hops > 0 or tier_label in ("国内中继", "Peer 中继"):
        hop_text = f"{relay_hops} 跳" if relay_hops > 0 else "中继"
        verdict = f"当前通过中继转发（{rtt_text} · {hop_text}），等待直连打洞升级"
        variant = "warn"
    elif tier_label == "局域网直连":
        verdict = f"当前通过局域网直连（{rtt_text}），流量不出境"
        variant = "ok"
    elif tier_label == "覆盖网":
        verdict = f"当前通过覆盖网直连（{rtt_text}），已避开公网中继"
        variant = "ok"
    else:
        verdict = f"当前通过公网直连（{rtt_text}），点对点加密直连"
        variant = "ok"

    # Anti-censorship & transport capability pills
    obf_mode = raw.get("obf_mode") if isinstance(raw.get("obf_mode"), str) else None
    obf_pill = {
        "id": "obf_udp",
        "label": f"ObfUDP v3 · {obf_mode}" if obf_mode else "ObfUDP v3 · 已启用",
        "variant": "ok",
    }

    pq_kem = raw.get("pq_kem")
    if pq_kem is False:
        pq_pill = {"id": "pq_kem", "label": "ML-KEM-768 · 未启用", "variant": "neutral"}
    elif isinstance(pq_kem, str) and pq_kem.strip():
        pq_pill = {"id": "pq_kem", "label": f"ML-KEM-768 · {pq_kem.strip()}", "variant": "info"}
    else:
        pq_pill = {"id": "pq_kem", "label": "ML-KEM-768 · 已就绪", "variant": "info"}

    genome = raw.get("obf_genome") if isinstance(raw.get("obf_genome"), dict) else None
    genome_label = "ActionTree · 待探测"
    genome_variant = "neutral"
    if genome:
        gen_num = genome.get("generation")
        if not isinstance(gen_num, int) or isinstance(gen_num, bool):
            gen_num = genome.get("gen") if isinstance(genome.get("gen"), int) else None
        action_tree = genome.get("action_tree", genome.get("actionTree"))
        tree_text = ""
        if action_tree:
            if isinstance(action_tree, str) and action_tree.strip():
                tree_text = f" ({action_tree.strip()})"
            elif isinstance(action_tree, (list, dict)):
                tree_text = f" ({len(action_tree)})"
        if gen_num is not None:
            genome_label = f"ActionTree · Gen {gen_num}{tree_text}"
            genome_variant = "ok"
        elif tree_text:
            genome_label = f"ActionTree{tree_text}"
            genome_variant = "ok"
        else:
            genome_label = "ActionTree · 已加载"
            genome_variant = "info"
    genome_pill = {"id": "action_tree", "label": genome_label, "variant": genome_variant}

    udp_hop = raw.get("udp_hop")
    if isinstance(udp_hop, dict) and udp_hop.get("enabled") is not False:
        parts: List[str] = []
        if isinstance(udp_hop.get("current_port"), int):
            parts.append(f":{udp_hop['current_port']}")
        if isinstance(udp_hop.get("interval_sec"), (int, float)):
            parts.append(f"{udp_hop['interval_sec']}s")
        detail = " / ".join(parts)
        hop_pill = {
            "id": "udp_hop",
            "label": f"udphop · 已开启 ({detail})" if detail else "udphop · 已开启",
            "variant": "ok",
        }
    elif udp_hop is True:
        hop_pill = {"id": "udp_hop", "label": "udphop · 已开启", "variant": "ok"}
    else:
        hop_pill = {"id": "udp_hop", "label": "udphop · 未开启", "variant": "neutral"}

    peer_relay_info = raw.get("peer_relay")
    if relay_hops > 0:
        relay_pill = {
            "id": "peer_relay",
            "label": f"Peer Relay · {relay_hops} 跳转发",
            "variant": "warn",
        }
    elif peer_relay_info is True or (
        isinstance(peer_relay_info, dict) and peer_relay_info.get("enabled", True)
    ):
        relay_pill = {"id": "peer_relay", "label": "Peer Relay · 就绪", "variant": "info"}
    else:
        relay_pill = {"id": "peer_relay", "label": "Peer Relay · 待命", "variant": "neutral"}

    # Competing-TUN coexistence state
    competing_detected = bool(raw.get("competing_tun_detected"))
    raw_routes = raw.get("competing_tun_routes")
    competing_routes = (
        [r.strip() for r in raw_routes if isinstance(r, str) and r.strip()]
        if isinstance(raw_routes, list)
        else []
    )
    exit_routes_active = bool(raw.get("exit_routes_active"))
    coex_mode = raw.get("coexistence_mode")
    if coex_mode not in ("clean", "mesh_coexist_ok", "exit_conflict"):
        if not competing_detected:
            coex_mode = "clean"
        elif exit_routes_active:
            coex_mode = "exit_conflict"
        else:
            coex_mode = "mesh_coexist_ok"

    hint = raw.get("competing_tun_hint")
    if isinstance(hint, str) and hint.strip():
        coex_hint = hint.strip()
    elif coex_mode == "exit_conflict":
        coex_hint = (
            "检测到其他代理 TUN 路由可能会覆盖 VeilMesh 的 /1 出口路由。"
            "建议先暂停 Clash/Mihomo/sing-box 的 TUN 模式，或点击「切回仅组网（和平共存）」。"
        )
    elif coex_mode == "mesh_coexist_ok":
        coex_hint = (
            "检测到其他代理 TUN · 当前「仅组网」可与 Clash/Mihomo/sing-box 和平共存（无需关闭原有代理）；"
            "仅在开启全流量出口时需先暂停其他代理 TUN。"
        )
    else:
        coex_hint = "未检测到冲突的代理虚拟网卡路由，可放心使用「仅组网」或「全流量走指定出口」。"

    return {
        "verdict": verdict,
        "verdict_variant": variant,
        "path_tier_label": tier_label or ("中继转发" if relay_hops > 0 else "待探测"),
        "rtt_ms": rtt_ms,
        "relay_hops": relay_hops,
        "pills": [obf_pill, pq_pill, genome_pill, hop_pill, relay_pill],
        "coexistence_mode": coex_mode,
        "competing_tun_detected": competing_detected or coex_mode != "clean",
        "competing_tun_routes": competing_routes,
        "coexistence_hint": coex_hint,
    }


# ---------------------------------------------------------------------------
# HTTP API Client (pure stdlib urllib)
# ---------------------------------------------------------------------------


class VeilMeshApiClient:
    """Thin HTTP client for local veilmesh-daemon REST API."""

    def __init__(self, base_url: str = "http://127.0.0.1:18920", timeout: float = 2.5) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        data_bytes: Optional[bytes] = None
        if body is not None:
            data_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        req = Request(url, data=data_bytes, headers=headers, method=method)
        try:
            with urlopen(req, timeout=timeout if timeout is not None else self.timeout) as resp:
                raw = resp.read()
                text = raw.decode("utf-8-sig", errors="replace").strip()
                if not text:
                    return {}
                try:
                    return json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ApiError(
                        f"{path} 返回了非 JSON 响应 (HTTP {resp.status})",
                        status_code=resp.status,
                        detail=text[:200],
                    ) from exc
        except HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8-sig", errors="replace").strip()
            except Exception:
                pass
            detail: Any = err_body
            msg = err_body or f"HTTP {exc.code}"
            if err_body:
                try:
                    parsed = json.loads(err_body)
                    if isinstance(parsed, dict):
                        detail = parsed
                        msg = str(parsed.get("error") or parsed.get("message") or msg)
                except json.JSONDecodeError:
                    pass
            raise ApiError(f"{path} 请求失败: {msg}", status_code=exc.code, detail=detail) from exc
        except (URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ApiError(f"无法连接本地服务 {self.base_url}{path}: {reason}", detail=str(reason)) from exc

    def get_health(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        data = self._request("GET", "/api/health", timeout=timeout)
        return data if isinstance(data, dict) else {}

    def get_status(self, timeout: Optional[float] = None) -> Dict[str, Any]:
        data = self._request("GET", "/api/status", timeout=timeout)
        return data if isinstance(data, dict) else {}

    def get_routes(self, timeout: Optional[float] = None) -> Any:
        return self._request("GET", "/api/routes", timeout=timeout)

    def post_join(self, join_uri: str, timeout: float = 5.0) -> Dict[str, Any]:
        if not isinstance(join_uri, str) or not join_uri.strip():
            raise ValueError("join_uri 不能为空")
        data = self._request("POST", "/api/client/join", body={"join_uri": join_uri.strip()}, timeout=timeout)
        return data if isinstance(data, dict) else {}

    def post_exit(
        self,
        exit_node: Optional[str],
        apply_system_routes: bool = True,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        normalized: Optional[str]
        if exit_node is None or str(exit_node).strip() in ("", "direct"):
            normalized = None
            apply_routes = False
        else:
            normalized = str(exit_node).strip().lower()
            apply_routes = bool(apply_system_routes)
        payload = {"exit_node_id": normalized, "apply_system_routes": apply_routes}
        data = self._request("POST", "/api/client/exit", body=payload, timeout=timeout)
        return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# Headless Daemon lifecycle manager
# ---------------------------------------------------------------------------


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="ascii") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "latin1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


class DaemonManager:
    """Locate, probe, start headless, and cleanly stop veilmesh-daemon.exe."""

    def __init__(
        self,
        app_dir: Optional[Path] = None,
        data_dir: Optional[Path] = None,
        port: int = 18920,
        tun_mode: str = "auto",
        mesh_cidr_v4: str = "10.196.0.0/16",
        exit_mode: str = "openwrt-passthrough",
        so_mark: str = "0x564D",
        local_app_data: Optional[str] = None,
    ) -> None:
        self.app_dir = Path(app_dir or Path(__file__).resolve().parent).resolve()
        self.data_dir = Path(data_dir or (self.app_dir / "data")).resolve()
        self.pid_file = self.data_dir / "daemon.pid"
        self.port = int(port)
        self.tun_mode = tun_mode
        self.mesh_cidr_v4 = mesh_cidr_v4
        self.exit_mode = exit_mode
        self.so_mark = so_mark
        self.local_app_data = (
            local_app_data if local_app_data is not None else os.environ.get("LOCALAPPDATA", "")
        )
        self.api = VeilMeshApiClient(base_url=f"http://127.0.0.1:{self.port}", timeout=2.0)
        self._managed_proc: Optional[subprocess.Popen[bytes]] = None
        self.managed_pid: Optional[int] = None

    def candidate_paths(self) -> List[Path]:
        cands = [self.app_dir / "veilmesh-daemon.exe"]
        if self.local_app_data:
            lad = Path(self.local_app_data)
            cands.append(lad / "veilmesh-runtime" / "veilmesh-daemon.exe")
            cands.append(lad / "veilmesh-target" / "release" / "veilmesh-daemon.exe")
        return cands

    def find_daemon_exe(self) -> Optional[Path]:
        for cand in self.candidate_paths():
            try:
                if cand.is_file():
                    return cand.resolve()
            except OSError:
                continue
        return None

    def is_healthy(self, timeout: float = 1.5) -> Tuple[bool, str]:
        try:
            payload = self.api.get_health(timeout=timeout)
            sig = payload.get("app") or payload.get("service")
            if sig == "veilmesh":
                return True, "OK (app=veilmesh)"
            return False, f"服务签名不匹配: {sig}"
        except ApiError as exc:
            return False, str(exc)

    def build_daemon_args(self) -> List[str]:
        args = [
            "--api-listen",
            f"127.0.0.1:{self.port}",
            "--data-dir",
            str(self.data_dir),
            "--tun-mode",
            self.tun_mode,
            "--mesh-cidr-v4",
            self.mesh_cidr_v4,
            "--exit-mode",
            self.exit_mode,
            "--so-mark",
            self.so_mark,
        ]
        apps_root = self.app_dir.parent
        panel_dir = apps_root / "panel-web"
        client_dir = apps_root / "client-web"
        if panel_dir.is_dir():
            args.extend(["--panel-dir", str(panel_dir.resolve())])
        if client_dir.is_dir():
            args.extend(["--client-dir", str(client_dir.resolve())])
        return args

    def start_daemon(
        self,
        wait_seconds: float = 6.0,
        log_fn: Optional[Callable[[str], None]] = None,
    ) -> Tuple[bool, str]:
        def emit(msg: str) -> None:
            if log_fn:
                log_fn(msg)

        healthy, reason = self.is_healthy(timeout=1.5)
        if healthy:
            emit(f"检测到已有 VeilMesh 后台服务在运行（端口 {self.port}）。")
            return True, "already_running"

        exe = self.find_daemon_exe()
        if exe is None:
            msg = "未找到 veilmesh-daemon.exe（已查找程序目录、%LOCALAPPDATA%\\veilmesh-runtime\\、%LOCALAPPDATA%\\veilmesh-target\\release\\）"
            emit(msg)
            return False, msg

        self.data_dir.mkdir(parents=True, exist_ok=True)
        cmd = [str(exe)] + self.build_daemon_args()
        kwargs: Dict[str, Any] = {
            "cwd": str(exe.parent),  # ensure wintun.dll next to daemon loads cleanly
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = CREATE_NO_WINDOW
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            kwargs["startupinfo"] = si

        emit(f"正在无窗口启动后台服务：{exe}")
        try:
            proc = subprocess.Popen(cmd, **kwargs)
        except OSError as exc:
            msg = f"启动后台服务失败：{exc}"
            emit(msg)
            return False, msg

        self._managed_proc = proc
        self.managed_pid = proc.pid
        try:
            _atomic_write_text(self.pid_file, str(proc.pid))
        except OSError as exc:
            emit(f"写入 PID 文件警告：{exc}")

        deadline = time.monotonic() + max(0.5, float(wait_seconds))
        last_reason = reason
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                msg = f"后台服务启动后提前退出（退出码 {proc.returncode}）"
                emit(msg)
                self._managed_proc = None
                self.managed_pid = None
                return False, msg
            ok, last_reason = self.is_healthy(timeout=1.0)
            if ok:
                emit(f"后台服务已就绪（PID {proc.pid}，http://127.0.0.1:{self.port}）。")
                return True, f"started (PID {proc.pid})"
            time.sleep(0.25)

        msg = f"后台服务已启动（PID {proc.pid}），但等待健康探针超时：{last_reason}"
        emit(msg)
        return False, msg

    def _pid_matches_veilmesh(self, pid: int) -> bool:
        if pid <= 0:
            return False
        if self._managed_proc is not None and self._managed_proc.pid == pid:
            return True
        if sys.platform != "win32":
            return False
        try:
            kwargs: Dict[str, Any] = {
                "capture_output": True,
                "timeout": 3,
                "creationflags": CREATE_NO_WINDOW,
            }
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                **kwargs,
            )
            if res.returncode != 0:
                return False
            out = _decode_bytes(res.stdout).lower()
            return "veilmesh" in out
        except Exception:
            return False

    def stop_managed_daemon(
        self,
        log_fn: Optional[Callable[[str], None]] = None,
        force_all: bool = False,
    ) -> bool:
        def emit(msg: str) -> None:
            if log_fn:
                log_fn(msg)

        stopped = False
        if self._managed_proc is not None:
            proc = self._managed_proc
            pid = proc.pid
            if proc.poll() is None:
                emit(f"正在停止托管的后台服务（PID {pid}）…")
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except OSError:
                    pass
                stopped = True
            self._managed_proc = None
            self.managed_pid = None
        elif self.pid_file.is_file():
            try:
                raw_pid = self.pid_file.read_text(encoding="ascii").strip()
                pid = int(raw_pid)
            except (OSError, ValueError):
                pid = 0
            if pid > 0 and self._pid_matches_veilmesh(pid):
                emit(f"正在停止 PID 文件记录的后台服务（PID {pid}）…")
                try:
                    if sys.platform == "win32":
                        subprocess.run(
                            ["taskkill", "/PID", str(pid), "/T", "/F"],
                            capture_output=True,
                            timeout=4,
                            creationflags=CREATE_NO_WINDOW,
                        )
                    else:
                        os.kill(pid, 15)
                    stopped = True
                except Exception:
                    pass

        if force_all and sys.platform == "win32":
            try:
                res = subprocess.run(
                    ["taskkill", "/F", "/IM", "veilmesh-daemon.exe"],
                    capture_output=True,
                    timeout=4,
                    creationflags=CREATE_NO_WINDOW,
                )
                out_text = _decode_bytes(res.stdout).strip()
                err_text = _decode_bytes(res.stderr).strip()
                if res.returncode == 0:
                    emit(f"已强制结束后台 veilmesh-daemon.exe。{out_text}")
                    stopped = True
                elif err_text and "not found" not in err_text.lower() and "没有找到" not in err_text:
                    emit(f"强制结束后台服务提示：{err_text}")
            except Exception as exc:
                emit(f"强制结束后台服务异常：{exc}")

        if self.pid_file.is_file():
            try:
                self.pid_file.unlink()
            except OSError:
                pass
        return stopped

    def stop_managed_daemon_all(self, log_fn: Optional[Callable[[str], None]] = None) -> bool:
        """Stop managed daemon and force-terminate any remaining veilmesh-daemon.exe."""
        return self.stop_managed_daemon(log_fn=log_fn, force_all=True)

    def restart_daemon(self, log_fn: Optional[Callable[[str], None]] = None) -> Tuple[bool, str]:
        self.stop_managed_daemon(log_fn=log_fn)
        time.sleep(0.3)
        return self.start_daemon(log_fn=log_fn)


# ---------------------------------------------------------------------------
# Atomic UI settings persistence (data/ui_settings.json)
# ---------------------------------------------------------------------------

UI_SETTINGS_FILENAME = "ui_settings.json"
DEFAULT_UI_SETTINGS: Dict[str, Any] = {
    "last_network_name": "",
    "last_exit_node": "direct",
    "apply_routes": False,
    "window_geometry": "",
}


def _atomic_write_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def load_ui_settings(data_dir: Path) -> Dict[str, Any]:
    """Load ui_settings.json safely with BOM handling and corrupted backup."""
    settings = dict(DEFAULT_UI_SETTINGS)
    path = Path(data_dir) / UI_SETTINGS_FILENAME
    if not path.is_file():
        return settings
    try:
        raw = path.read_text(encoding="utf-8-sig")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("ui_settings.json 根节点不是对象")
        for key in DEFAULT_UI_SETTINGS:
            if key in parsed:
                settings[key] = parsed[key]
        settings["last_network_name"] = str(settings.get("last_network_name") or "")
        settings["last_exit_node"] = str(settings.get("last_exit_node") or "direct")
        settings["apply_routes"] = bool(settings.get("apply_routes", False))
        settings["window_geometry"] = str(settings.get("window_geometry") or "")
        return settings
    except (OSError, json.JSONDecodeError, ValueError):
        try:
            corrupted = path.with_suffix(".json.corrupted")
            os.replace(path, corrupted)
        except OSError:
            pass
        return dict(DEFAULT_UI_SETTINGS)


def save_ui_settings(data_dir: Path, settings: Dict[str, Any]) -> Path:
    """Atomically persist ui_settings.json via .tmp + fsync + os.replace."""
    merged = dict(DEFAULT_UI_SETTINGS)
    for key in DEFAULT_UI_SETTINGS:
        if key in settings:
            merged[key] = settings[key]
    merged["last_network_name"] = str(merged.get("last_network_name") or "")
    merged["last_exit_node"] = str(merged.get("last_exit_node") or "direct")
    merged["apply_routes"] = bool(merged.get("apply_routes", False))
    merged["window_geometry"] = str(merged.get("window_geometry") or "")
    path = Path(data_dir) / UI_SETTINGS_FILENAME
    _atomic_write_utf8(path, json.dumps(merged, ensure_ascii=False, indent=2) + "\n")
    return path


# ---------------------------------------------------------------------------
# UAC Elevation helper
# ---------------------------------------------------------------------------


def _find_pythonw_exe(app_dir: Path) -> str:
    candidates = [
        app_dir / ".venv" / "Scripts" / "pythonw.exe",
        Path(sys.executable).with_name("pythonw.exe"),
        Path(sys.executable),
    ]
    for cand in candidates:
        if cand.is_file():
            return str(cand.resolve())
    return sys.executable


def relaunch_as_admin(
    app_dir: Optional[Path] = None,
    daemon_manager: Optional[DaemonManager] = None,
) -> Tuple[bool, str]:
    """Stop managed daemon (force_all=True) and relaunch veilmesh_qt.py elevated via UAC."""
    resolved_app_dir = Path(app_dir or Path(__file__).resolve().parent).resolve()
    qt_script = resolved_app_dir / "veilmesh_qt.py"
    if daemon_manager is not None:
        daemon_manager.stop_managed_daemon(force_all=True)
    else:
        DaemonManager(app_dir=resolved_app_dir).stop_managed_daemon(force_all=True)

    if sys.platform != "win32":
        return False, "仅 Windows 支持 UAC 提权重启"

    pythonw_exe = _find_pythonw_exe(resolved_app_dir)
    params = f'"{qt_script}"'
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            pythonw_exe,
            params,
            str(resolved_app_dir),
            1,
        )
    except Exception as exc:
        return False, f"调用 UAC 提权失败：{exc}"

    if int(ret) > 32:
        return True, "已发起管理员权限重启请求"
    return False, f"用户取消或 UAC 提权失败（返回值 {ret}）"


# ---------------------------------------------------------------------------
# Peer utilities: *.vm.local domain & non-blocking ping helper
# ---------------------------------------------------------------------------

_DOMAIN_INVALID_RE = re.compile(r"[^a-z0-9-]+")
_PING_RTT_RE = re.compile(r"(?:平均|Average)\s*=\s*(\d+\s*ms)", re.IGNORECASE)
_PING_SINGLE_RTT_RE = re.compile(r"(?:时间|time)[=<]\s*(\d+\s*ms)", re.IGNORECASE)


def format_peer_vm_local_domain(peer: Dict[str, Any]) -> str:
    """Return a clean `<name>.vm.local` hostname for a peer dict."""
    raw_name = str(peer.get("name") or "").strip().lower()
    slug = _DOMAIN_INVALID_RE.sub("-", raw_name).strip("-")
    if not slug:
        nid = str(peer.get("node_id") or "").strip().lower()
        slug = nid[:8] if nid else "peer"
    return f"{slug}.vm.local"


def ping_peer_host(ip: str, count: int = 2, timeout_ms: int = 1500) -> Tuple[bool, str]:
    """Run `ping -n <count> -w <timeout_ms> <ip>` without console window and decode safely."""
    target = str(ip or "").strip()
    if not target or target == "—":
        return False, "该设备暂无可用虚拟 IP"
    if re.search(r"[\s;&|`$]", target):
        return False, f"无效的 IP 地址：{target}"

    if sys.platform == "win32":
        cmd = ["ping", "-n", str(int(count)), "-w", str(int(timeout_ms)), target]
        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "timeout": max(4, int(count) * 2 + 2),
            "creationflags": CREATE_NO_WINDOW,
        }
    else:
        cmd = ["ping", "-c", str(int(count)), "-W", str(max(1, int(timeout_ms) // 1000)), target]
        kwargs = {"capture_output": True, "timeout": max(4, int(count) * 2 + 2)}

    try:
        res = subprocess.run(cmd, **kwargs)
    except Exception as exc:
        return False, f"Ping 异常：{exc}"

    out = _decode_bytes(res.stdout or b"") + "\n" + _decode_bytes(res.stderr or b"")
    if res.returncode == 0:
        m = _PING_RTT_RE.search(out)
        if m:
            return True, f"Ping {target} 通畅 · 平均延迟 {m.group(1)}"
        m_single = _PING_SINGLE_RTT_RE.search(out)
        if m_single:
            return True, f"Ping {target} 通畅 · 延迟 {m_single.group(1)}"
        return True, f"Ping {target} 通畅"
    return False, f"Ping {target} 超时或不可达"


# ---------------------------------------------------------------------------
# Sanitized diagnostics bundle exporter
# ---------------------------------------------------------------------------

_SCRUB_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"([?&;\s\"']?)(nk|sig|spk)\s*=\s*[^&\s\"',;]+", re.IGNORECASE), r"\1\2=[REDACTED]"),
    (
        re.compile(
            r'("(?:nk|sig|spk|network_key|private_key|root_privkey|token|auth_token|access_token|secret|password)"\s*:\s*")([^"]*)(")',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"([A-Za-z]:\\Users\\)[^\\/\s\"']+"), r"\1<USER>"),
    (re.compile(r"([A-Za-z]:/Users/)[^\\/\s\"']+"), r"\1<USER>"),
    (re.compile(r"(/home/)[^/\s\"']+"), r"\1<USER>"),
    (re.compile(r"(/Users/)[^/\s\"']+"), r"\1<USER>"),
)

_SENSITIVE_JSON_KEYS = frozenset(
    {"nk", "sig", "spk", "network_key", "private_key", "root_privkey", "token", "auth_token", "access_token", "secret", "password"}
)


def sanitize_text(text: str) -> str:
    """Scrub secrets (`nk=`, `sig=`, `spk=`, tokens) and user home paths from text."""
    out = str(text)
    try:
        home_str = str(Path.home())
        if home_str:
            out = out.replace(home_str, "<HOME>")
            out = out.replace(home_str.replace("\\", "/"), "<HOME>")
    except Exception:
        pass
    for pattern, repl in _SCRUB_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in _SENSITIVE_JSON_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = _sanitize_obj(v)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_obj(item) for item in obj]
    if isinstance(obj, str):
        return sanitize_text(obj)
    return obj


def export_sanitized_diagnostics(
    status: Any,
    routes: Any,
    logs: Any,
    out_dir: Path,
) -> Path:
    """Scrub sensitive fields & user home paths and atomically write diag-<timestamp>.txt."""
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = Path(out_dir) / f"diag-{ts}.txt"

    status_json = json.dumps(_sanitize_obj(status if status is not None else {}), ensure_ascii=False, indent=2)
    routes_json = json.dumps(_sanitize_obj(routes if routes is not None else []), ensure_ascii=False, indent=2)
    if isinstance(logs, (list, tuple)):
        logs_text = "\n".join(sanitize_text(str(line)) for line in logs)
    else:
        logs_text = sanitize_text(str(logs or ""))

    content = (
        f"VeilMesh 脱敏诊断包\n"
        f"生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"平台：{sys.platform}\n"
        f"管理员权限：{'是' if is_admin() else '否'}\n"
        f"\n=== 状态摘要 (/api/status，已脱敏) ===\n{status_json}\n"
        f"\n=== 路由摘要 (/api/routes，已脱敏) ===\n{routes_json}\n"
        f"\n=== 运行日志（已脱敏） ===\n{logs_text}\n"
    )
    _atomic_write_utf8(target, content)
    return target
