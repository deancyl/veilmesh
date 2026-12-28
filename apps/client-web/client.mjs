// VeilMesh End-User Client Web Panel
// Pure ES module (zero build step, zero npm dependencies).

export const JOIN_URI_PREFIX = "veilmesh://join?";
const REQUIRED_JOIN_PARAMS = Object.freeze(["net", "rk", "rdv", "sid", "exp", "sig"]);
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX128_RE = /^[0-9a-fA-F]{128}$/;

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

  const allowed = new Set([...REQUIRED_JOIN_PARAMS, "name"]);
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

  return {
    uri: trimmed,
    network_id: params.net.toLowerCase(),
    root_pubkey: params.rk.toLowerCase(),
    rendezvous_addr: decodeURIComponent(params.rdv),
    short_id: params.sid.toLowerCase(),
    expiry_sec: Number(params.exp),
    network_name: params.name ? decodeURIComponent(params.name) : null,
  };
}

export function formatBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function normalizeClientStatus(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const peers = Array.isArray(src.peers) ? src.peers : [];
  const activePeer = peers.find((p) => p?.online) ?? peers[0] ?? null;

  const ipv4 = src.virtual_ipv4 || src.ipv4 || activePeer?.virtual_ipv4 || activePeer?.ipv4 || "—";
  const ipv6 = src.virtual_ipv6 || src.ipv6 || activePeer?.virtual_ipv6 || activePeer?.ipv6 || "—";
  const tun_mode = typeof src.tun_mode === "string" ? src.tun_mode : "api-only";
  const tun_active = Boolean(src.tun_active);

  const rttMs =
    typeof src.rtt_ms === "number"
      ? src.rtt_ms
      : typeof activePeer?.rtt_ms === "number"
        ? activePeer.rtt_ms
        : null;
  const relayHops =
    typeof src.relay_hops === "number"
      ? src.relay_hops
      : typeof activePeer?.relay_hops === "number"
        ? activePeer.relay_hops
        : 0;
  const txBytes = typeof src.tx_bytes === "number" ? src.tx_bytes : null;
  const rxBytes = typeof src.rx_bytes === "number" ? src.rx_bytes : null;

  let linkType = "unknown";
  let linkLabel = "待探测";
  if (rttMs !== null || activePeer) {
    if (relayHops > 0) {
      linkType = "relay";
      linkLabel = `国内中继 (${relayHops} 跳)`;
    } else {
      linkType = "p2p";
      linkLabel = "P2P 直连";
    }
  }

  return {
    ipv4,
    ipv6,
    tun_mode,
    tun_active,
    rttMs,
    relayHops,
    txBytes,
    rxBytes,
    linkType,
    linkLabel,
    peers,
  };
}

export function buildExitOptions(nodes = [], defaultExitId = null) {
  const options = [
    { value: "direct", label: "直连（不走出口节点）" },
    { value: "openwrt_home", label: "OpenWrt 家庭出口（默认）" },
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

export function createDemoClientStatus() {
  return normalizeClientStatus({
    virtual_ipv4: "100.64.0.12",
    virtual_ipv6: "fd01:2345:6789::c",
    tun_mode: "mock",
    tun_active: false,
    rtt_ms: 14,
    relay_hops: 0,
    tx_bytes: 1843200,
    rx_bytes: 5242880,
    peers: [
      {
        node_id: "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233",
        name: "openwrt-home",
        ipv4: "100.64.0.1",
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
    selectedExit: "openwrt_home",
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

  function renderStatus() {
    const st = state.status;
    const connBadge = el("connBadge");
    connBadge.textContent = state.connected ? "已连接本地 Daemon" : "演示模式（无后端）";
    connBadge.className = state.connected ? "badge badge-ok" : "badge badge-warn";

    const linkBadge = el("linkTypeBadge");
    linkBadge.textContent = st.linkLabel;
    linkBadge.className =
      st.linkType === "p2p" ? "badge badge-ok" : st.linkType === "relay" ? "badge badge-warn" : "badge badge-neutral";

    el("valIpv4").textContent = st.ipv4;
    el("valIpv6").textContent = st.ipv6;
    el("valTun").textContent = `${st.tun_mode} / ${st.tun_active ? "已激活" : "未激活"}`;
    el("valRtt").textContent = st.rttMs !== null ? `${st.rttMs} ms` : "—";
    el("valTx").textContent = formatBytes(st.txBytes);
    el("valRx").textContent = formatBytes(st.rxBytes);

    const sel = el("selectExitNode");
    const opts = buildExitOptions(st.peers, st.peers[0]?.node_id || null);
    sel.textContent = "";
    for (const o of opts) {
      const optEl = document.createElement("option");
      optEl.value = o.value;
      optEl.textContent = o.label;
      sel.appendChild(optEl);
    }
    if (opts.some((o) => o.value === state.selectedExit)) {
      sel.value = state.selectedExit;
    }
    const activeOpt = opts.find((o) => o.value === sel.value);
    el("exitCurrentBadge").textContent = activeOpt ? activeOpt.label.split("（")[0] : "直连";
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
      showBanner(`未检测到本地 VeilMesh daemon，当前显示演示状态。原因：${err.message}`, "warn");
    }
    renderStatus();
  }

  el("btnRefreshStatus").addEventListener("click", refreshStatus);

  el("btnJoinClear").addEventListener("click", () => {
    el("inputJoinUri").value = "";
    el("joinStatusBadge").textContent = "未提交";
    el("joinStatusBadge").className = "badge badge-neutral";
    showJoinFeedback("");
  });

  el("btnJoinSubmit").addEventListener("click", async () => {
    const raw = el("inputJoinUri").value;
    const badge = el("joinStatusBadge");
    let parsed;
    try {
      parsed = validateJoinUri(raw);
    } catch (err) {
      badge.textContent = "格式无效";
      badge.className = "badge badge-danger";
      showJoinFeedback(`本地校验未通过：${err.message}`, "danger");
      return;
    }

    try {
      const resp = await fetchJson("/api/client/join", {
        method: "POST",
        body: JSON.stringify({ join_uri: parsed.uri }),
      });
      badge.textContent = "已入网";
      badge.className = "badge badge-ok";
      const netLabel = resp?.network_name || parsed.network_name || parsed.network_id.slice(0, 10);
      showJoinFeedback(`已成功加入网络：${netLabel}（rdv=${resp?.rendezvous_addr || parsed.rendezvous_addr}）`, "ok");
      await refreshStatus();
    } catch (err) {
      badge.textContent = state.connected ? "入网失败" : "待连接 Daemon";
      badge.className = "badge badge-warn";
      showJoinFeedback(`提交 POST /api/client/join 失败：${err.message}`, "warn");
    }
  });

  el("btnApplyExit").addEventListener("click", () => {
    const sel = el("selectExitNode");
    state.selectedExit = sel.value;
    const label = sel.options[sel.selectedIndex]?.textContent || sel.value;
    el("exitCurrentBadge").textContent = label.split("（")[0];
    el("exitHint").textContent = state.connected
      ? `已切换本机偏好为「${label}」（全局策略请前往管理控制台签名发布）`
      : `演示模式已切换预览为「${label}」`;
  });

  refreshStatus();
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  bootstrapClientUi();
}
