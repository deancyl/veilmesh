// VeilMesh End-User Client Web Panel
// Pure ES module (zero build step, zero npm dependencies).

export const JOIN_URI_PREFIX = "veilmesh://join?";
export const SHORT_CODE_PREFIX = "VM1-";
const REQUIRED_JOIN_PARAMS = Object.freeze(["net", "rk", "rdv", "sid", "exp", "sig"]);
const ALLOWED_JOIN_PARAMS = new Set([...REQUIRED_JOIN_PARAMS, "name", "spk", "sni", "nk"]);
const SHORT_KEY_TO_URI = Object.freeze({
  n: "net",
  k: "rk",
  r: "rdv",
  s: "sid",
  e: "exp",
  m: "name",
  p: "spk",
  i: "sni",
  z: "nk",
  g: "sig",
});
const URI_KEY_TO_SHORT = Object.freeze(
  Object.fromEntries(Object.entries(SHORT_KEY_TO_URI).map(([s, u]) => [u, s]))
);
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX128_RE = /^[0-9a-fA-F]{128}$/;

function crc16Ccitt(bytes) {
  let crc = 0xffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc ^= (bytes[i] & 0xff) << 8;
    for (let bit = 0; bit < 8; bit += 1) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc & 0xffff;
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = typeof btoa === "function" ? btoa(binary) : Buffer.from(bytes).toString("base64");
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("短邀请码 Base64URL 字符无效");
  }
  const padLen = (4 - (str.length % 4)) % 4;
  if (padLen === 3) {
    throw new Error("短邀请码 Base64URL 长度非法");
  }
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  if (typeof atob === "function") {
    const binary = atob(base64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(base64, "base64"));
}

/**
 * Encode a `veilmesh://join?...` URI into a reversible short code:
 * `VM1-<base64url>-<4-hex-crc16>`.
 */
export function encodeShortInviteCode(joinUri) {
  if (typeof joinUri !== "string") {
    throw new Error("邀请链接必须是字符串");
  }
  const trimmed = joinUri.trim();
  if (!trimmed.startsWith(JOIN_URI_PREFIX)) {
    throw new Error("仅支持将 veilmesh://join?... 邀请链接编码为短码");
  }
  const query = trimmed.slice(JOIN_URI_PREFIX.length);
  if (!query) throw new Error("邀请链接缺少查询参数");

  const compact = {};
  for (const part of query.split("&")) {
    if (!part) throw new Error("邀请链接包含空参数");
    const eq = part.indexOf("=");
    if (eq === -1) throw new Error(`邀请链接参数缺少 '=': ${part}`);
    const key = part.slice(0, eq);
    const rawVal = part.slice(eq + 1);
    if (!ALLOWED_JOIN_PARAMS.has(key)) throw new Error(`邀请链接包含未知参数: ${key}`);
    const shortKey = URI_KEY_TO_SHORT[key];
    if (Object.prototype.hasOwnProperty.call(compact, shortKey)) {
      throw new Error(`邀请链接包含重复参数: ${key}`);
    }
    compact[shortKey] = rawVal;
  }
  for (const req of REQUIRED_JOIN_PARAMS) {
    const shortKey = URI_KEY_TO_SHORT[req];
    if (!Object.prototype.hasOwnProperty.call(compact, shortKey) || !compact[shortKey]) {
      throw new Error(`邀请链接缺少必需参数: ${req}`);
    }
  }

  const payloadBytes = new TextEncoder().encode(JSON.stringify(compact));
  const payloadB64 = bytesToBase64Url(payloadBytes);
  const crcHex = crc16Ccitt(payloadBytes).toString(16).padStart(4, "0");
  return `${SHORT_CODE_PREFIX}${payloadB64}-${crcHex}`;
}

/**
 * Decode a `VM1-<base64url>-<4-hex-crc16>` short code back into the exact
 * `veilmesh://join?...` URI string. Rejects malformed or tampered codes with
 * plain-Chinese Error messages.
 */
export function decodeShortInviteCode(code) {
  if (typeof code !== "string") {
    throw new Error("短邀请码必须是字符串");
  }
  const trimmed = code.trim();
  if (!trimmed.startsWith(SHORT_CODE_PREFIX)) {
    throw new Error("短邀请码必须以 VM1- 开头");
  }
  const body = trimmed.slice(SHORT_CODE_PREFIX.length);
  const dashIdx = body.lastIndexOf("-");
  if (dashIdx <= 0 || dashIdx !== body.length - 5) {
    throw new Error("短邀请码格式错误（应为 VM1-<内容>-<4位校验码>）");
  }
  const payloadB64 = body.slice(0, dashIdx);
  const crcHex = body.slice(dashIdx + 1).toLowerCase();
  if (!/^[0-9a-f]{4}$/.test(crcHex)) {
    throw new Error("短邀请码校验位格式无效（应为 4 位十六进制）");
  }

  const payloadBytes = base64UrlToBytes(payloadB64);
  const actualCrc = crc16Ccitt(payloadBytes).toString(16).padStart(4, "0");
  if (actualCrc !== crcHex) {
    throw new Error(`短邀请码校验失败：内容可能被截断或篡改（期望 ${crcHex}，实际 ${actualCrc}）`);
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes));
  } catch {
    throw new Error("短邀请码内容无法解析为有效 JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("短邀请码内部结构无效");
  }

  const pairs = [];
  const seen = new Set();
  for (const [shortKey, rawVal] of Object.entries(parsed)) {
    const uriKey = SHORT_KEY_TO_URI[shortKey];
    if (!uriKey) throw new Error(`短邀请码包含未知字段: ${shortKey}`);
    if (typeof rawVal !== "string") throw new Error(`短邀请码字段值必须是字符串: ${uriKey}`);
    if (seen.has(uriKey)) throw new Error(`短邀请码包含重复字段: ${uriKey}`);
    seen.add(uriKey);
    pairs.push(`${uriKey}=${rawVal}`);
  }
  for (const req of REQUIRED_JOIN_PARAMS) {
    if (!seen.has(req)) throw new Error(`短邀请码缺少必需参数: ${req}`);
  }
  return `${JOIN_URI_PREFIX}${pairs.join("&")}`;
}

/**
 * Resolve user input that may be EITHER a full `veilmesh://join?...` URI
 * or a `VM1-...` short code into a validated join object.
 */
export function resolveJoinInput(rawInput) {
  if (typeof rawInput !== "string") {
    throw new Error("邀请链接或短邀请码必须是字符串");
  }
  const trimmed = rawInput.trim();
  if (trimmed.startsWith(SHORT_CODE_PREFIX)) {
    const decodedUri = decodeShortInviteCode(trimmed);
    return { ...validateJoinUri(decodedUri), fromShortCode: true };
  }
  return { ...validateJoinUri(trimmed), fromShortCode: false };
}

const DEFAULT_COMPETING_TUN_HINT =
  "检测到本机正在运行其他代理软件的虚拟网卡（如 Clash / Mihomo / sing-box 的 FakeIP TUN）。① 仅组网和平共存：只用内网互访时无需动原有代理；② 全流量走路由器出口：对方更精细路由（/3~/10 或 198.18.0.x）会覆盖 VeilMesh 出口路由，如需走家里路由器上网请先暂停其他代理的 TUN 模式。";

/**
 * Validate a `veilmesh://join?...` URI format before submitting to POST /api/client/join.
 * Returns parsed summary fields on success; throws descriptive Chinese error on failure.
 */
export function validateJoinUri(rawUri) {
  if (typeof rawUri !== "string") {
    throw new Error("邀请链接必须是字符串");
  }
  const trimmed = rawUri.trim();
  if (!trimmed.startsWith(JOIN_URI_PREFIX)) {
    throw new Error("邀请链接必须以 veilmesh://join? 开头");
  }
  const query = trimmed.slice(JOIN_URI_PREFIX.length);
  if (!query) {
    throw new Error("邀请链接缺少查询参数");
  }

  const allowed = new Set([...REQUIRED_JOIN_PARAMS, "name", "spk", "sni", "nk"]);
  const params = {};
  for (const part of query.split("&")) {
    if (!part) throw new Error("邀请链接包含空参数");
    const eq = part.indexOf("=");
    if (eq === -1) throw new Error(`参数缺少 '=': ${part}`);
    const key = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (!allowed.has(key)) throw new Error(`未知参数: ${key}`);
    if (Object.prototype.hasOwnProperty.call(params, key)) {
      throw new Error(`重复参数: ${key}`);
    }
    params[key] = val;
  }

  for (const req of REQUIRED_JOIN_PARAMS) {
    if (!Object.prototype.hasOwnProperty.call(params, req) || !params[req]) {
      throw new Error(`缺少必需参数: ${req}`);
    }
  }
  if (!HEX64_RE.test(params.net)) throw new Error("参数 net 必须是 64 位十六进制");
  if (!HEX64_RE.test(params.rk)) throw new Error("参数 rk 必须是 64 位十六进制");
  if (!HEX16_RE.test(params.sid)) throw new Error("参数 sid 必须是 16 位十六进制");
  if (!HEX128_RE.test(params.sig)) throw new Error("参数 sig 必须是 128 位十六进制");
  if (!/^\d+$/.test(params.exp)) throw new Error("参数 exp 必须是非负整数");
  if (params.spk !== undefined && !HEX64_RE.test(params.spk)) {
    throw new Error("参数 spk 必须是 64 位十六进制");
  }
  if (params.nk !== undefined && !HEX64_RE.test(params.nk)) {
    throw new Error("参数 nk 必须是 64 位十六进制");
  }
  let sni = null;
  if (params.sni !== undefined) {
    sni = decodeURIComponent(params.sni);
    if (!sni || /[\s\u0000-\u001f\u007f]/.test(sni)) {
      throw new Error("参数 sni 必须是非空且不含空白/控制字符的域名");
    }
  }

  return {
    uri: trimmed,
    network_id: params.net.toLowerCase(),
    root_pubkey: params.rk.toLowerCase(),
    rendezvous_addr: decodeURIComponent(params.rdv),
    short_id: params.sid.toLowerCase(),
    expiry_sec: Number(params.exp),
    network_name: params.name ? decodeURIComponent(params.name) : null,
    server_pubkey: params.spk ? params.spk.toLowerCase() : null,
    sni,
    network_key: params.nk ? params.nk.toLowerCase() : null,
  };
}

/**
 * Format a parsed invite URI into human-friendly plain-Chinese preview details
 * shown to the user immediately after pasting before clicking Join.
 */
export function formatInvitePreview(parsed, nowSec = Math.floor(Date.now() / 1000)) {
  if (!parsed || typeof parsed !== "object") {
    throw new Error("邀请链接预览输入无效");
  }
  const shortNetId =
    typeof parsed.network_id === "string" && parsed.network_id.length >= 8
      ? `${parsed.network_id.slice(0, 8)}…`
      : "未知";
  const networkName =
    typeof parsed.network_name === "string" && parsed.network_name.trim()
      ? parsed.network_name.trim()
      : `未命名网络 (${shortNetId})`;
  const rendezvousAddr =
    typeof parsed.rendezvous_addr === "string" && parsed.rendezvous_addr.trim()
      ? parsed.rendezvous_addr.trim()
      : "未指定";
  const disguiseDomain =
    typeof parsed.sni === "string" && parsed.sni.trim()
      ? parsed.sni.trim()
      : "未指定（将使用默认伪装）";
  const hasZeroKnowledgeKey = Boolean(parsed.network_key);
  const zeroKnowledgeLabel = hasZeroKnowledgeKey
    ? "已包含真零知识密钥 (nk) · 打洞服务器不可见内网信息"
    : "未包含独立 nk 密钥（将使用兼容派生密钥）";
  const hasServerPubkey = Boolean(parsed.server_pubkey);
  const serverAuthLabel = hasServerPubkey
    ? "已绑定服务器公钥 (spk) · 防中间人伪冒"
    : "未绑定服务器公钥 (spk)";

  let isExpired = false;
  let expiryLabel = "永不过期";
  if (typeof parsed.expiry_sec === "number" && Number.isFinite(parsed.expiry_sec) && parsed.expiry_sec > 0) {
    isExpired = nowSec > parsed.expiry_sec;
    const formatted = new Date(parsed.expiry_sec * 1000).toLocaleString("zh-CN", { hour12: false });
    expiryLabel = isExpired ? `已过期（${formatted}）` : `${formatted} 前有效`;
  }

  const summaryText =
    `网络名称：${networkName}｜打洞 VPS：${rendezvousAddr}｜伪装域名：${disguiseDomain}｜零知识密钥：${
      hasZeroKnowledgeKey ? "已启用 (含 nk)" : "未启用"
    }｜有效期：${expiryLabel}`;

  return {
    networkName,
    rendezvousAddr,
    disguiseDomain,
    hasZeroKnowledgeKey,
    zeroKnowledgeLabel,
    hasServerPubkey,
    serverAuthLabel,
    expiryLabel,
    isExpired,
    summaryText,
  };
}

export function mapPathTierLabel(pathTier, relayHops = 0) {
  if (typeof relayHops === "number" && relayHops > 0) {
    return "国内中继";
  }
  const normalized = typeof pathTier === "string" ? pathTier.trim().toLowerCase() : "";
  if (!normalized) return null;
  if (normalized === "lanphysical" || normalized === "lan_physical" || normalized === "lan") {
    return "局域网直连";
  }
  if (
    normalized === "directipv6" ||
    normalized === "direct_ipv6" ||
    normalized === "directpublicipv4" ||
    normalized === "direct_public_ipv4" ||
    normalized === "public_direct" ||
    normalized === "direct"
  ) {
    return "公网直连";
  }
  if (normalized === "overlaycgnat" || normalized === "overlay_cgnat" || normalized === "overlay") {
    return "覆盖网";
  }
  if (normalized === "relay" || normalized === "domestic_relay") {
    return "国内中继";
  }
  return null;
}

export function formatBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

/**
 * Format plain-Chinese path diagnosis verdict and feature status pills from
 * raw or normalized `/api/status` data. Gracefully handles older daemons
 * that omit optional `obf_genome`, `udp_hop`, `obf_mode`, or `pq_kem` fields.
 */
export function formatPathDiagnosticVerdict(statusInput) {
  const raw = statusInput && typeof statusInput === "object" ? statusInput : {};
  const peers = Array.isArray(raw.peers) ? raw.peers : [];
  const activePeer = peers.find((p) => p?.online) ?? peers[0] ?? null;
  const endpoints = Array.isArray(raw.active_peer_endpoints) ? raw.active_peer_endpoints : [];
  const primaryEp = endpoints[0] ?? null;

  const rttMs =
    typeof raw.rttMs === "number"
      ? raw.rttMs
      : typeof raw.rtt_ms === "number"
        ? raw.rtt_ms
        : typeof primaryEp?.rtt_ms === "number"
          ? primaryEp.rtt_ms
          : typeof raw.rtt_ewma_ms === "number" && raw.rtt_ewma_ms > 0
            ? raw.rtt_ewma_ms
            : typeof activePeer?.rtt_ms === "number"
              ? activePeer.rtt_ms
              : null;

  const relayHops =
    typeof raw.relayHops === "number"
      ? raw.relayHops
      : typeof raw.relay_hops === "number"
        ? raw.relay_hops
        : typeof activePeer?.relay_hops === "number"
          ? activePeer.relay_hops
          : typeof activePeer?.hops === "number"
            ? activePeer.hops
            : 0;

  const rttText = rttMs !== null ? `${Math.round(rttMs)}ms` : "测速中";

  const tierLabel =
    mapPathTierLabel(primaryEp?.path_tier || raw.path_tier, relayHops) ||
    (typeof raw.pathTierLabel === "string" && raw.pathTierLabel !== "待探测" ? raw.pathTierLabel : null);

  let verdict = "尚未发现对端，请先粘贴邀请码入网或检查打洞服务";
  let verdictVariant = "neutral";

  if (!activePeer && !primaryEp && rttMs === null) {
    verdict = "尚未发现对端，请先粘贴邀请码入网或检查打洞服务";
    verdictVariant = "neutral";
  } else if (relayHops > 0 || tierLabel === "国内中继") {
    const hopText = relayHops > 0 ? `${relayHops} 跳` : "中继";
    verdict = `当前通过国内中继转发（${rttText} · ${hopText}），等待直连打洞升级`;
    verdictVariant = "warn";
  } else if (tierLabel === "局域网直连") {
    verdict = `当前通过局域网直连（${rttText}），流量不出境`;
    verdictVariant = "ok";
  } else if (tierLabel === "覆盖网") {
    verdict = `当前通过覆盖网直连（${rttText}），已避开公网中继`;
    verdictVariant = "ok";
  } else {
    verdict = `当前通过公网直连（${rttText}），点对点加密直连`;
    verdictVariant = "ok";
  }

  // Optional status pills
  const obfMode = typeof raw.obf_mode === "string" ? raw.obf_mode : null;
  const obfPill = {
    id: "obf_udp",
    label: obfMode ? `ObfUDP v3 掩码 · ${obfMode}` : "ObfUDP v3 掩码 · 已启用",
    variant: "ok",
  };

  const pqKem = raw.pq_kem;
  const pqPill =
    pqKem === false
      ? { id: "pq_kem", label: "ML-KEM-768 抗量子 · 未启用", variant: "neutral" }
      : {
          id: "pq_kem",
          label: typeof pqKem === "string" && pqKem ? `ML-KEM-768 抗量子 · ${pqKem}` : "ML-KEM-768 抗量子 · 已就绪",
          variant: "info",
        };

  const genome = raw.obf_genome && typeof raw.obf_genome === "object" ? raw.obf_genome : null;
  let genomeLabel = "基因引擎 · 待探测";
  let genomeVariant = "neutral";
  if (genome) {
    const genNum =
      typeof genome.generation === "number"
        ? genome.generation
        : typeof genome.gen === "number"
          ? genome.gen
          : null;
    const actionTree = genome.action_tree ?? genome.actionTree ?? null;
    const hasTree =
      Boolean(actionTree) &&
      (typeof actionTree === "string"
        ? actionTree.trim().length > 0
        : Array.isArray(actionTree)
          ? actionTree.length > 0
          : typeof actionTree === "object"
            ? Object.keys(actionTree).length > 0
            : true);
    const treeText = hasTree
      ? typeof actionTree === "string"
        ? ` + ActionTree(${actionTree})`
        : Array.isArray(actionTree)
          ? ` + ActionTree(${actionTree.length})`
          : " + ActionTree"
      : "";
    if (genNum !== null) {
      genomeLabel = `基因引擎 · Gen ${genNum}${treeText}`;
      genomeVariant = "ok";
    } else if (hasTree) {
      genomeLabel = `基因引擎${treeText}`;
      genomeVariant = "ok";
    } else {
      genomeLabel = "基因引擎 · 已加载";
      genomeVariant = "info";
    }
  }
  const genomePill = { id: "obf_genome", label: genomeLabel, variant: genomeVariant };

  const udpHop = raw.udp_hop && typeof raw.udp_hop === "object" ? raw.udp_hop : null;
  let hopLabel = "udphop 端口跳跃 · 未开启";
  let hopVariant = "neutral";
  if (udpHop && udpHop.enabled !== false) {
    const port = typeof udpHop.current_port === "number" ? `:${udpHop.current_port}` : "";
    const interval = typeof udpHop.interval_sec === "number" ? `${udpHop.interval_sec}s` : "";
    const detail = [port, interval].filter(Boolean).join(" / ");
    hopLabel = detail ? `udphop 端口跳跃 · 已开启 (${detail})` : "udphop 端口跳跃 · 已开启";
    hopVariant = "ok";
  } else if (raw.udp_hop === true) {
    hopLabel = "udphop 端口跳跃 · 已开启";
    hopVariant = "ok";
  }
  const hopPill = { id: "udp_hop", label: hopLabel, variant: hopVariant };

  return {
    verdict,
    verdictVariant,
    rttMs,
    relayHops,
    pills: [obfPill, pqPill, genomePill, hopPill],
  };
}

export function normalizeClientStatus(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const peers = Array.isArray(src.peers) ? src.peers : [];
  const activePeer = peers.find((p) => p?.online) ?? peers[0] ?? null;
  const activePeerEndpoints = Array.isArray(src.active_peer_endpoints) ? src.active_peer_endpoints : [];
  const primaryEndpoint = activePeerEndpoints[0] ?? null;

  const ipv4 = src.virtual_ipv4 || src.ipv4 || activePeer?.virtual_ipv4 || activePeer?.ipv4 || "—";
  const ipv6 = src.virtual_ipv6 || src.ipv6 || activePeer?.virtual_ipv6 || activePeer?.ipv6 || "—";
  const meshCidrV4 = typeof src.mesh_cidr_v4 === "string" && src.mesh_cidr_v4 ? src.mesh_cidr_v4 : "10.196.0.0/16";
  const tun_mode = typeof src.tun_mode === "string" ? src.tun_mode : "api-only";
  const tun_active = Boolean(src.tun_active);

  const rttMs =
    typeof src.rtt_ms === "number"
      ? src.rtt_ms
      : typeof primaryEndpoint?.rtt_ms === "number"
        ? primaryEndpoint.rtt_ms
        : typeof src.rtt_ewma_ms === "number" && src.rtt_ewma_ms > 0
          ? src.rtt_ewma_ms
          : typeof activePeer?.rtt_ms === "number"
            ? activePeer.rtt_ms
            : null;
  const relayHops =
    typeof src.relay_hops === "number"
      ? src.relay_hops
      : typeof activePeer?.relay_hops === "number"
        ? activePeer.relay_hops
        : typeof activePeer?.hops === "number"
          ? activePeer.hops
          : 0;
  const txBytes = typeof src.tx_bytes === "number" ? src.tx_bytes : null;
  const rxBytes = typeof src.rx_bytes === "number" ? src.rx_bytes : null;

  let linkType = "unknown";
  let linkLabel = "待探测";
  if (rttMs !== null || activePeer || primaryEndpoint) {
    if (relayHops > 0) {
      linkType = "relay";
      linkLabel = `国内中继 (${relayHops} 跳)`;
    } else {
      linkType = "p2p";
      linkLabel = "P2P 直连";
    }
  }

  const mappedTier = mapPathTierLabel(primaryEndpoint?.path_tier || src.path_tier, relayHops);
  const pathTierLabel =
    mappedTier || (linkType === "relay" ? "国内中继" : linkType === "p2p" ? "公网直连" : "待探测");

  const defaultExitNode =
    typeof src.default_exit_node === "string" && HEX64_RE.test(src.default_exit_node)
      ? src.default_exit_node.toLowerCase()
      : null;
  const exitRoutesActive = Boolean(src.exit_routes_active);
  const exitPeerObj = defaultExitNode
    ? peers.find((p) => typeof p?.node_id === "string" && p.node_id.toLowerCase() === defaultExitNode)
    : null;
  const exitPeerName = exitPeerObj?.name || (defaultExitNode ? `${defaultExitNode.slice(0, 8)}…` : null);
  const egressMode = defaultExitNode || exitRoutesActive ? "exit" : "direct";
  const egressModeLabel =
    egressMode === "exit"
      ? `全流量走指定出口${exitPeerName ? `（${exitPeerName}）` : ""}`
      : "仅设备互通（上网直连）";

  const competingTunDetected = Boolean(src.competing_tun_detected);
  const competingTunRoutes = Array.isArray(src.competing_tun_routes)
    ? src.competing_tun_routes.filter((r) => typeof r === "string" && r.trim()).map((r) => r.trim())
    : [];
  const competingTunHint =
    typeof src.competing_tun_hint === "string" && src.competing_tun_hint.trim()
      ? src.competing_tun_hint.trim()
      : competingTunDetected
        ? DEFAULT_COMPETING_TUN_HINT
        : null;
  const coexistenceMode =
    src.coexistence_mode === "clean" ||
    src.coexistence_mode === "mesh_coexist_ok" ||
    src.coexistence_mode === "exit_conflict"
      ? src.coexistence_mode
      : !competingTunDetected
        ? "clean"
        : exitRoutesActive
          ? "exit_conflict"
          : "mesh_coexist_ok";
  const coexistenceLabel =
    coexistenceMode === "exit_conflict"
      ? "全流量出口与代理 TUN 冲突"
      : coexistenceMode === "mesh_coexist_ok"
        ? "仅组网 · 与其他代理和平共存"
        : "无冲突 · 可自由切换";
  const coexistenceAdvice =
    coexistenceMode === "exit_conflict"
      ? "检测到其他代理 TUN 路由可能会覆盖 VeilMesh 的 /1 出口路由。建议先暂停 Clash/Mihomo/sing-box 的 TUN 模式，或点击「切回仅组网（和平共存）」。"
      : coexistenceMode === "mesh_coexist_ok"
        ? "当前仅用于虚拟内网组网互访，无需关闭原有代理软件（Clash/Mihomo/sing-box 可继续正常运行）；仅在开启「全流量走路由器出口」时需先暂停其他代理 TUN。"
        : "未检测到冲突的代理虚拟网卡路由，可放心使用「仅组网」或「全流量走指定出口」。";
  const rendezvousConnected =
    typeof src.rendezvous_connected === "boolean" ? src.rendezvous_connected : null;

  return {
    ipv4,
    ipv6,
    meshCidrV4,
    tun_mode,
    tun_active,
    rttMs,
    relayHops,
    txBytes,
    rxBytes,
    linkType,
    linkLabel,
    pathTierLabel,
    defaultExitNode,
    exitRoutesActive,
    egressMode,
    egressModeLabel,
    competingTunDetected,
    competingTunRoutes,
    competingTunHint,
    coexistenceMode,
    coexistenceLabel,
    coexistenceAdvice,
    rendezvousConnected,
    activePeerEndpoints,
    peers,
    obf_mode: typeof src.obf_mode === "string" ? src.obf_mode : null,
    pq_kem: src.pq_kem !== undefined ? src.pq_kem : null,
    obf_genome: src.obf_genome && typeof src.obf_genome === "object" ? src.obf_genome : null,
    udp_hop: src.udp_hop !== undefined ? src.udp_hop : null,
    diagnostics: formatPathDiagnosticVerdict(src),
  };
}

export function buildExitOptions(nodes = [], defaultExitId = null) {
  const options = [
    { value: "direct", label: "直连（仅设备互通，不走出口节点）" },
    { value: "openwrt_home", label: "家里路由器出口（默认推荐）" },
  ];
  const seen = new Set(["direct", "openwrt_home"]);
  for (const node of Array.isArray(nodes) ? nodes : []) {
    const id = typeof node?.node_id === "string" ? node.node_id.toLowerCase() : "";
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = node?.name || id.slice(0, 8);
    const isDefault = defaultExitId && id === String(defaultExitId).toLowerCase();
    options.push({
      value: id,
      label: isDefault ? `${name} [全局默认]` : name,
    });
  }
  return options;
}

/**
 * Resolve UI exit selection into the exact JSON payload expected by POST /api/client/exit:
 * `{ exit_node_id: string | null, apply_system_routes: boolean }`.
 */
export function buildClientExitPayload(
  selectedExit,
  { defaultExitNodeId = null, peers = [], applySystemRoutes = true } = {}
) {
  const val = typeof selectedExit === "string" ? selectedExit.trim() : "";
  if (!val || val === "direct") {
    return {
      exit_node_id: null,
      apply_system_routes: false,
    };
  }

  if (val === "openwrt_home") {
    let resolved =
      typeof defaultExitNodeId === "string" && HEX64_RE.test(defaultExitNodeId)
        ? defaultExitNodeId.toLowerCase()
        : null;
    if (!resolved && Array.isArray(peers)) {
      const candidate =
        peers.find((p) => Array.isArray(p?.roles) && p.roles.includes("exit_node") && HEX64_RE.test(p?.node_id || "")) ||
        peers.find((p) => typeof p?.name === "string" && /openwrt/i.test(p.name) && HEX64_RE.test(p?.node_id || "")) ||
        peers.find((p) => p?.online && HEX64_RE.test(p?.node_id || "")) ||
        peers.find((p) => HEX64_RE.test(p?.node_id || ""));
      if (candidate) {
        resolved = candidate.node_id.toLowerCase();
      }
    }
    if (!resolved) {
      throw new Error("暂未发现可用的家里路由器出口节点，请先加入网络或在下拉框中选择具体节点");
    }
    return {
      exit_node_id: resolved,
      apply_system_routes: Boolean(applySystemRoutes),
    };
  }

  if (!HEX64_RE.test(val)) {
    throw new Error(`出口节点 ID 格式无效（需为 64 位十六进制）：${val}`);
  }
  return {
    exit_node_id: val.toLowerCase(),
    apply_system_routes: Boolean(applySystemRoutes),
  };
}

/**
 * Send a real `POST /api/client/exit` request with `{ exit_node_id, apply_system_routes }`.
 */
export async function applyClientExit(fetchJsonFn, selectedExit, options = {}) {
  const payload = buildClientExitPayload(selectedExit, options);
  const response = await fetchJsonFn("/api/client/exit", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  return { payload, response };
}

export function createDemoClientStatus() {
  return normalizeClientStatus({
    mesh_cidr_v4: "10.196.0.0/16",
    virtual_ipv4: "10.196.0.12",
    virtual_ipv6: "fd01:2345:6789::c",
    tun_mode: "mock",
    tun_active: false,
    rtt_ms: 14,
    relay_hops: 0,
    tx_bytes: 1843200,
    rx_bytes: 5242880,
    default_exit_node: null,
    exit_routes_active: false,
    competing_tun_detected: false,
    competing_tun_routes: [],
    coexistence_mode: "clean",
    competing_tun_hint: null,
    active_peer_endpoints: [
      {
        node_id: "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233",
        endpoint: "192.168.2.1:51820",
        path_tier: "LanPhysical",
        fitness_score: 972,
        rtt_ms: 14,
      },
    ],
    peers: [
      {
        node_id: "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233",
        name: "openwrt-home",
        roles: ["exit_node"],
        ipv4: "10.196.0.1",
        ipv6: "fd01:2345:6789::1",
        rtt_ms: 14,
        relay_hops: 0,
        online: true,
      },
    ],
  });
}

// ---------------------------------------------------------------------------
// Browser UI bootstrap (skipped in Node.js unit test environment)
// ---------------------------------------------------------------------------

function bootstrapClientUi() {
  const el = (id) => document.getElementById(id);
  const state = {
    connected: false,
    status: createDemoClientStatus(),
    selectedExit: "direct",
  };

  function showBanner(text, variant = "info") {
    const banner = el("clientBanner");
    if (!banner) return;
    if (!text) {
      banner.hidden = true;
      banner.textContent = "";
      return;
    }
    banner.hidden = false;
    banner.textContent = text;
    banner.className = `notice-banner ${variant}`;
  }

  function showJoinFeedback(text, variant = "info") {
    const box = el("joinFeedback");
    if (!box) return;
    if (!text) {
      box.hidden = true;
      box.textContent = "";
      return;
    }
    box.hidden = false;
    box.textContent = text;
    box.className = `notice-banner ${variant}`;
  }

  function renderInvitePreview(rawUri) {
    const card = el("invitePreviewCard");
    if (!card) return;
    const trimmed = String(rawUri || "").trim();
    if (!trimmed) {
      card.hidden = true;
      card.textContent = "";
      return;
    }

    card.hidden = false;
    card.textContent = "";

    let parsed;
    try {
      parsed = resolveJoinInput(trimmed);
    } catch (err) {
      card.className = "preview-card preview-warn";
      const title = document.createElement("div");
      title.className = "preview-title";
      title.textContent = "邀请链接或短邀请码格式尚未完整或有误";
      const detail = document.createElement("div");
      detail.className = "preview-sub";
      detail.textContent = err.message;
      card.appendChild(title);
      card.appendChild(detail);
      return;
    }

    const info = formatInvitePreview(parsed);
    card.className = info.isExpired ? "preview-card preview-danger" : "preview-card preview-ok";

    const head = document.createElement("div");
    head.className = "preview-head";
    const title = document.createElement("span");
    title.className = "preview-title";
    title.textContent = parsed.fromShortCode
      ? "短邀请码已解析（确认信息无误后再点击加入）"
      : "入网邀请预览（确认信息无误后再点击加入）";
    const zkBadge = document.createElement("span");
    zkBadge.className = info.hasZeroKnowledgeKey ? "badge badge-ok" : "badge badge-warn";
    zkBadge.textContent = info.hasZeroKnowledgeKey ? "真零知识 (含 nk)" : "未含 nk 密钥";
    head.appendChild(title);
    head.appendChild(zkBadge);
    card.appendChild(head);

    const rows = [
      ["网络名称", info.networkName],
      ["境外打洞 VPS", info.rendezvousAddr],
      ["伪装域名 (sni)", info.disguiseDomain],
      ["零知识加密 (nk)", info.zeroKnowledgeLabel],
      ["邀请有效期", info.expiryLabel],
    ];
    const grid = document.createElement("dl");
    grid.className = "preview-grid";
    for (const [k, v] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      if (k === "邀请有效期" && info.isExpired) {
        dd.className = "text-danger";
      }
      grid.appendChild(dt);
      grid.appendChild(dd);
    }
    card.appendChild(grid);
  }

  function renderCompetingTunWarning(st) {
    const banner = el("competingTunBanner");
    if (!banner) return;
    banner.textContent = "";
    if (!st.competingTunDetected) {
      banner.hidden = true;
      return;
    }

    banner.hidden = false;
    banner.className = st.coexistenceMode === "exit_conflict" ? "notice-banner danger" : "notice-banner warn";

    const title = document.createElement("div");
    title.className = "banner-title";
    title.textContent =
      st.coexistenceMode === "exit_conflict"
        ? "⚠ 全流量出口与本机代理 TUN 存在路由冲突"
        : "ℹ 检测到其他代理 TUN · 当前「仅组网」可和平共存（无需关闭原有代理）";
    banner.appendChild(title);

    const detail = document.createElement("div");
    detail.textContent = st.competingTunHint || st.coexistenceAdvice || DEFAULT_COMPETING_TUN_HINT;
    banner.appendChild(detail);

    if (Array.isArray(st.competingTunRoutes) && st.competingTunRoutes.length > 0) {
      const routesLine = document.createElement("div");
      routesLine.className = "coexist-routes mono";
      routesLine.textContent = `冲突路由：${st.competingTunRoutes.join(" · ")}`;
      banner.appendChild(routesLine);
    }

    if (st.coexistenceMode === "exit_conflict") {
      const actions = document.createElement("div");
      actions.className = "banner-actions";
      const btn = document.createElement("button");
      btn.id = "btnSwitchMeshCoexist";
      btn.type = "button";
      btn.className = "btn btn-sm";
      btn.textContent = "切回仅组网（和平共存）";
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await applyClientExit(fetchJson, "direct", {
            defaultExitNodeId: state.status.defaultExitNode,
            peers: state.status.peers,
            applySystemRoutes: false,
          });
          state.selectedExit = "direct";
          const hint = el("exitHint");
          if (hint) {
            hint.textContent = "已切回仅组网模式，原有代理可继续正常运行。";
          }
          await refreshStatus();
        } catch (err) {
          showBanner(`切回仅组网失败：${err.message}`, "warn");
        } finally {
          btn.disabled = false;
        }
      });
      actions.appendChild(btn);
      banner.appendChild(actions);
    }
  }

  function renderStatus() {
    const st = state.status;
    const connBadge = el("connBadge");
    if (state.connected) {
      connBadge.textContent = st.rendezvousConnected ? "已连接本地服务 · 打洞在线" : "已连接本地服务";
      connBadge.className = "badge badge-ok";
    } else {
      connBadge.textContent = "演示模式（未连本地服务）";
      connBadge.className = "badge badge-warn";
    }

    const linkBadge = el("linkTypeBadge");
    linkBadge.textContent = st.pathTierLabel !== "待探测" ? st.pathTierLabel : st.linkLabel;
    linkBadge.className =
      st.linkType === "p2p" ? "badge badge-ok" : st.linkType === "relay" ? "badge badge-warn" : "badge badge-neutral";

    if (el("valPathTier")) {
      el("valPathTier").textContent = st.pathTierLabel;
    }
    if (el("valEgressMode")) {
      el("valEgressMode").textContent = st.egressModeLabel;
    }
    if (el("valCoexistence")) {
      el("valCoexistence").textContent = st.coexistenceLabel;
      el("valCoexistence").title = st.coexistenceAdvice;
    }

    const diag = st.diagnostics || formatPathDiagnosticVerdict(st);
    const verdictBox = el("pathVerdictBox");
    if (verdictBox) {
      verdictBox.textContent = diag.verdict;
      verdictBox.className = `verdict-box ${diag.verdictVariant}`;
    }
    const pillsRow = el("diagPillsRow");
    if (pillsRow) {
      pillsRow.textContent = "";
      for (const pill of diag.pills) {
        const span = document.createElement("span");
        span.className = `diag-pill ${pill.variant}`;
        const dot = document.createElement("span");
        dot.className = "pill-dot";
        const txt = document.createElement("span");
        txt.textContent = pill.label;
        span.appendChild(dot);
        span.appendChild(txt);
        pillsRow.appendChild(span);
      }
    }

    el("valIpv4").textContent = st.ipv4;
    el("valIpv6").textContent = st.ipv6;
    el("valTun").textContent = `${st.tun_mode} / ${st.tun_active ? "已激活" : "未激活"}`;
    el("valRtt").textContent = st.rttMs !== null ? `${st.rttMs} ms` : "—";
    el("valTx").textContent = formatBytes(st.txBytes);
    el("valRx").textContent = formatBytes(st.rxBytes);

    renderCompetingTunWarning(st);

    const sel = el("selectExitNode");
    const opts = buildExitOptions(st.peers, st.defaultExitNode || st.peers[0]?.node_id || null);
    sel.textContent = "";
    for (const o of opts) {
      const optEl = document.createElement("option");
      optEl.value = o.value;
      optEl.textContent = o.label;
      sel.appendChild(optEl);
    }

    if (st.defaultExitNode && opts.some((o) => o.value === st.defaultExitNode)) {
      state.selectedExit = st.defaultExitNode;
    } else if (!st.defaultExitNode && state.connected && state.selectedExit !== "direct") {
      state.selectedExit = "direct";
    }
    if (opts.some((o) => o.value === state.selectedExit)) {
      sel.value = state.selectedExit;
    }

    const exitBadge = el("exitCurrentBadge");
    exitBadge.textContent = st.egressMode === "exit" ? "全流量走指定出口" : "仅设备互通";
    exitBadge.className = st.egressMode === "exit" ? "badge badge-ok" : "badge badge-info";

    syncRouteCheckboxState();
  }

  function syncRouteCheckboxState() {
    const sel = el("selectExitNode");
    const chk = el("chkApplySystemRoutes");
    if (!sel || !chk) return;
    const isDirect = sel.value === "direct";
    chk.disabled = isDirect;
    if (isDirect) {
      chk.checked = false;
    } else if (!chk.dataset.userTouched) {
      chk.checked = true;
    }
  }

  async function fetchJson(url, options = {}, timeoutMs = 2800) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(url, {
        ...options,
        signal: controller.signal,
        headers: {
          Accept: "application/json",
          ...(options.body ? { "Content-Type": "application/json" } : {}),
          ...(options.headers || {}),
        },
      });
      const text = await resp.text();
      let json = null;
      if (text) {
        try {
          json = JSON.parse(text);
        } catch {
          throw new Error(`${url} 返回了非 JSON 响应 (HTTP ${resp.status})`);
        }
      }
      if (!resp.ok) {
        throw new Error(json?.error || json?.message || text || `HTTP ${resp.status}`);
      }
      return json;
    } finally {
      clearTimeout(timer);
    }
  }

  async function refreshStatus() {
    try {
      await fetchJson("/api/health");
      const rawStatus = await fetchJson("/api/status");
      state.connected = true;
      state.status = normalizeClientStatus(rawStatus);
      showBanner("");
    } catch (err) {
      state.connected = false;
      state.status = createDemoClientStatus();
      showBanner(`未检测到本地 VeilMesh 服务，当前显示演示状态。原因：${err.message}`, "warn");
    }
    renderStatus();
  }

  el("btnRefreshStatus").addEventListener("click", refreshStatus);

  el("inputJoinUri").addEventListener("input", (evt) => {
    renderInvitePreview(evt.target.value);
  });

  el("btnJoinClear").addEventListener("click", () => {
    el("inputJoinUri").value = "";
    el("joinStatusBadge").textContent = "未入网";
    el("joinStatusBadge").className = "badge badge-neutral";
    renderInvitePreview("");
    showJoinFeedback("");
  });

  el("btnJoinSubmit").addEventListener("click", async () => {
    const raw = el("inputJoinUri").value;
    const badge = el("joinStatusBadge");
    let parsed;
    try {
      parsed = resolveJoinInput(raw);
    } catch (err) {
      badge.textContent = "格式无效";
      badge.className = "badge badge-danger";
      showJoinFeedback(`本地校验未通过：${err.message}`, "danger");
      return;
    }
    renderInvitePreview(raw);

    try {
      const resp = await fetchJson("/api/client/join", {
        method: "POST",
        body: JSON.stringify({ join_uri: parsed.uri }),
      });
      badge.textContent = "已入网";
      badge.className = "badge badge-ok";
      const netLabel = resp?.network_name || parsed.network_name || parsed.network_id.slice(0, 10);
      showJoinFeedback(`已成功加入网络：${netLabel}（打洞服务器：${resp?.rendezvous_addr || parsed.rendezvous_addr}）`, "ok");
      await refreshStatus();
    } catch (err) {
      badge.textContent = state.connected ? "入网失败" : "待连接本地服务";
      badge.className = "badge badge-warn";
      showJoinFeedback(`提交 POST /api/client/join 失败：${err.message}`, "warn");
    }
  });

  el("selectExitNode").addEventListener("change", () => {
    syncRouteCheckboxState();
  });

  el("chkApplySystemRoutes")?.addEventListener("change", (evt) => {
    evt.target.dataset.userTouched = "1";
  });

  el("btnApplyExit").addEventListener("click", async () => {
    const sel = el("selectExitNode");
    const chk = el("chkApplySystemRoutes");
    const hint = el("exitHint");
    const selectedValue = sel.value;
    const label = sel.options[sel.selectedIndex]?.textContent || selectedValue;
    const applyRoutes = chk ? chk.checked : selectedValue !== "direct";

    let previewPayload;
    try {
      previewPayload = buildClientExitPayload(selectedValue, {
        defaultExitNodeId: state.status.defaultExitNode,
        peers: state.status.peers,
        applySystemRoutes: applyRoutes,
      });
    } catch (err) {
      hint.textContent = err.message;
      showBanner(err.message, "warn");
      return;
    }

    if (previewPayload.exit_node_id !== null && typeof window.confirm === "function") {
      const ok = window.confirm(
        `确定要切换上网出口为「${label}」吗？\n\n` +
          `将发生的变化：${
            previewPayload.apply_system_routes
              ? "本机全部上网流量将通过加密隧道转发到该出口节点（并安装系统出口路由）。"
              : "已记录出口偏好，暂不接管系统默认路由。"
          }\n` +
          `如何恢复：恢复直连或退出客户端会自动还原网络。`
      );
      if (!ok) {
        hint.textContent = "已取消切换出口";
        return;
      }
    }

    const btn = el("btnApplyExit");
    btn.disabled = true;
    hint.textContent = "正在提交出口设置到本机服务…";
    try {
      const { payload, response } = await applyClientExit(fetchJson, selectedValue, {
        defaultExitNodeId: state.status.defaultExitNode,
        peers: state.status.peers,
        applySystemRoutes: applyRoutes,
      });
      state.selectedExit = payload.exit_node_id || "direct";
      const msg =
        response?.message ||
        (payload.exit_node_id
          ? `已切换出口至「${label}」${response?.routes_applied ? "（系统路由已生效）" : ""}`
          : "已恢复直连（仅设备互通），原有网络路由已还原");
      hint.textContent = msg;
      if (response?.competing_tun_detected) {
        showBanner(
          `出口已切换，但检测到其他代理虚拟网卡冲突：${response.competing_tun_hint || DEFAULT_COMPETING_TUN_HINT}`,
          "warn"
        );
      }
      await refreshStatus();
    } catch (err) {
      hint.textContent = `切换出口失败：${err.message}`;
      showBanner(`调用 POST /api/client/exit 失败：${err.message}`, "warn");
    } finally {
      btn.disabled = false;
    }
  });

  refreshStatus();
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  bootstrapClientUi();
}
