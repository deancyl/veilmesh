import {
  buildPolicyDocument,
  bumpEpoch,
  canonicalPolicyJson,
  canonicalizePolicyDocument,
  decryptPolicySnapshot,
  encryptPolicySnapshot,
  generateRootKeyPair,
  importRootKeyPairFromPkcs8,
  isEd25519Supported,
  revokeNode,
  authorizeNode,
  setDefaultExit,
  setDnsPolicy,
  setPerNodeExit,
  signPolicyDocument,
} from "./crypto.mjs";

const ROLE_LABELS = {
  client: "客户端",
  exit_node: "出口节点",
  relay: "中继",
  panel: "控制台",
};

const EXIT_MODE_LABELS = {
  openwrt_passthrough: "OpenWrt 透明直通",
  builtin_split: "VeilMesh 内置分流",
};

const MODE_LABELS = {
  mesh_internal: "内网直连模式",
  zero_knowledge_public: "零知识公网模式",
};

function createDemoState() {
  const networkId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const openwrtId = "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
  const winId = "bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff001122334455";
  const macId = "cc33dd44ee55ff6600112233445566778899aabbccddeeff0011223344556677";
  const phoneId = "dd44ee55ff6600112233445566778899aabbccddeeff00112233445566778899";

  const policy = buildPolicyDocument({
    network_id: networkId,
    epoch: 7,
    issued_at: Math.floor(Date.now() / 1000) - 180,
    nodes: [
      {
        node_id: openwrtId,
        x25519_pub: "11".repeat(32),
        name: "openwrt-home",
        roles: ["exit_node", "relay"],
      },
      {
        node_id: winId,
        x25519_pub: "22".repeat(32),
        name: "win11-workstation",
        roles: ["client", "panel"],
      },
      {
        node_id: macId,
        x25519_pub: "33".repeat(32),
        name: "macbook-pro",
        roles: ["client"],
      },
      {
        node_id: phoneId,
        x25519_pub: "44".repeat(32),
        name: "pixel-mobile",
        roles: ["client"],
      },
    ],
    revoked_nodes: [],
    exit_policy: {
      default_exit_node: openwrtId,
      per_node_exit: {},
      exit_mode: "openwrt_passthrough",
    },
    dns_policy: {
      upstream_dns: "100.64.0.1:53",
      follow_exit_dns: true,
    },
  });

  const peerMeta = {
    [openwrtId]: { ipv4: "100.64.0.1", ipv6: "fd01:2345:6789::1", nat: "Cone (Public v6)", rttMs: 6, hops: 0, online: true },
    [winId]: { ipv4: "100.64.0.12", ipv6: "fd01:2345:6789::c", nat: "Full Cone", rttMs: 8, hops: 0, online: true },
    [macId]: { ipv4: "100.64.0.27", ipv6: "fd01:2345:6789::1b", nat: "Port Restricted", rttMs: 24, hops: 0, online: true },
    [phoneId]: { ipv4: "100.64.0.41", ipv6: "fd01:2345:6789::29", nat: "Symmetric (CGNAT)", rttMs: 62, hops: 1, online: true },
  };

  return { policy, peerMeta };
}

const state = {
  connected: false,
  mode: "mesh_internal", // "mesh_internal" | "zero_knowledge_public"
  policy: null,
  signedPolicy: null,
  peerMeta: {},
  rootKeyPair: null, // Strictly in-memory only
  ed25519Ok: null,
  autoScroll: true,
  manualPauseScroll: false,
  logLines: [],
};

const el = (id) => document.getElementById(id);

function shortHex(hex, head = 8, tail = 6) {
  if (!hex || hex.length <= head + tail + 2) return hex || "—";
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function formatTime(date = new Date()) {
  return date.toTimeString().slice(0, 8);
}

function hasActiveSelectionInLogs() {
  const sel = window.getSelection?.();
  if (!sel || sel.isCollapsed) return false;
  const logBox = el("logContainer");
  if (!logBox) return false;
  const anchor = sel.anchorNode;
  const focus = sel.focusNode;
  return Boolean((anchor && logBox.contains(anchor)) || (focus && logBox.contains(focus)));
}

function isNearBottom(node, threshold = 28) {
  return node.scrollHeight - node.scrollTop - node.clientHeight <= threshold;
}

function updateScrollBadge() {
  const badge = el("logScrollState");
  const btn = el("btnToggleLogScroll");
  if (!badge || !btn) return;
  if (state.manualPauseScroll) {
    badge.textContent = "已暂停滚底";
    badge.className = "badge badge-warn";
    btn.textContent = "继续滚底";
  } else if (!state.autoScroll) {
    badge.textContent = "上翻/选区暂停";
    badge.className = "badge badge-warn";
    btn.textContent = "回到底部";
  } else {
    badge.textContent = "自动滚底";
    badge.className = "badge badge-ok";
    btn.textContent = "暂停滚底";
  }
}

function appendLog(level, message) {
  const ts = formatTime();
  const formatted = `[${ts}] [${level.toUpperCase()}] ${message}`;
  state.logLines.push(formatted);
  if (state.logLines.length > 500) {
    state.logLines.shift();
  }

  const box = el("logContainer");
  if (!box) return;
  const shouldScroll = !state.manualPauseScroll && state.autoScroll && !hasActiveSelectionInLogs() && isNearBottom(box);

  const line = document.createElement("div");
  line.className = `log-line log-level-${level}`;
  const tsSpan = document.createElement("span");
  tsSpan.className = "log-ts";
  tsSpan.textContent = ts;
  const msgSpan = document.createElement("span");
  msgSpan.textContent = message;
  line.appendChild(tsSpan);
  line.appendChild(msgSpan);
  box.appendChild(line);

  while (box.childElementCount > 500) {
    box.removeChild(box.firstElementChild);
  }

  if (shouldScroll) {
    box.scrollTop = box.scrollHeight;
  }
  updateScrollBadge();
}

function showBanner(text, isWarn = false) {
  const banner = el("statusBanner");
  if (!banner) return;
  if (!text) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.textContent = text;
  banner.className = isWarn ? "notice-banner warn" : "notice-banner";
}

function getNodeName(nodeId) {
  const found = state.policy?.nodes?.find((n) => n.node_id === nodeId);
  return found ? found.name : shortHex(nodeId);
}

function makeBadge(text, variant = "neutral") {
  const span = document.createElement("span");
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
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
      const detail = json?.error || json?.message || text || `HTTP ${resp.status}`;
      throw new Error(`${url} 请求失败: ${detail}`);
    }
    return json;
  } finally {
    clearTimeout(timer);
  }
}

function normalizePeerMetaFromStatus(statusData) {
  const meta = {};
  const peers = Array.isArray(statusData?.peers) ? statusData.peers : [];
  for (const p of peers) {
    if (!p?.node_id) continue;
    meta[String(p.node_id).toLowerCase()] = {
      ipv4: p.ipv4 || p.virtual_ipv4 || "—",
      ipv6: p.ipv6 || p.virtual_ipv6 || "—",
      nat: p.nat_type || p.nat || "未知",
      rttMs: typeof p.rtt_ms === "number" ? p.rtt_ms : null,
      hops: typeof p.relay_hops === "number" ? p.relay_hops : 0,
      online: Boolean(p.online ?? true),
    };
  }
  return meta;
}

async function loadFromDaemon() {
  const demoFallback = createDemoState();
  try {
    const health = await fetchJson("/api/health");
    const status = await fetchJson("/api/status");
    const policyResp = await fetchJson("/api/policy");
    const rawDoc = policyResp?.document ?? policyResp;
    const policy = canonicalizePolicyDocument(rawDoc);

    state.connected = true;
    state.policy = policy;
    state.signedPolicy = policyResp?.signature ? policyResp : null;
    state.peerMeta = normalizePeerMetaFromStatus(status);
    if (health?.mode === "zero_knowledge_public" || health?.mode === "mesh_internal") {
      state.mode = health.mode;
    }

    showBanner("");
    appendLog("ok", `已连接本地 node-daemon（epoch=${policy.epoch}，在线节点=${Object.values(state.peerMeta).filter((p) => p.online).length}）`);
  } catch (err) {
    state.connected = false;
    state.policy = demoFallback.policy;
    state.signedPolicy = null;
    state.peerMeta = demoFallback.peerMeta;
    const reason = err instanceof Error ? err.message : String(err);
    showBanner(`未检测到本地 VeilMesh node-daemon，已切换至只读/本地模拟演示数据。原因：${reason}`, true);
    appendLog("warn", `后端 API 不可用，已回退演示模式：${reason}`);
  }
  renderAll();
}

async function persistPolicy(nextDoc, reasonLabel) {
  const bumped = bumpEpoch(nextDoc);
  state.policy = bumped;
  state.signedPolicy = null;

  if (state.rootKeyPair) {
    try {
      state.signedPolicy = await signPolicyDocument(state.rootKeyPair, bumped);
      appendLog("ok", `已使用内存 Ed25519 Root 密钥自动签名 epoch=${bumped.epoch}`);
    } catch (err) {
      appendLog("error", `自动签名失败：${err.message}`);
    }
  }

  const payload = state.signedPolicy ?? { document: bumped, signature: null };

  if (state.connected) {
    try {
      await fetchJson("/api/policy", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      appendLog("ok", `${reasonLabel} -> 已推送至 /api/policy（epoch=${bumped.epoch}）`);
    } catch (err) {
      appendLog("error", `${reasonLabel} 推送 /api/policy 失败：${err.message}`);
      showBanner(`策略推送失败：${err.message}`, true);
    }
  } else {
    appendLog("info", `${reasonLabel}（演示模式已更新本地策略，epoch=${bumped.epoch}）`);
  }

  renderAll();
}

function renderOverview() {
  const policy = state.policy;
  if (!policy) return;

  const connBadge = el("connBadge");
  connBadge.textContent = state.connected ? "已连接 Daemon" : "演示模式（无后端）";
  connBadge.className = state.connected ? "badge badge-ok" : "badge badge-warn";

  const modeLabel = MODE_LABELS[state.mode] || state.mode;
  const modeBadge = el("modeBadge");
  modeBadge.textContent = modeLabel;
  modeBadge.className = state.mode === "mesh_internal" ? "badge badge-ok" : "badge badge-info";

  el("btnToggleMode").textContent =
    state.mode === "mesh_internal" ? "切换为零知识公网模式" : "切换为内网直连模式";

  el("statNetworkId").textContent = shortHex(policy.network_id, 10, 6);
  el("statNetworkId").title = policy.network_id;
  el("statEpoch").textContent = `#${policy.epoch}`;

  const revokedSet = new Set(policy.revoked_nodes);
  const authorizedCount = policy.nodes.filter((n) => !revokedSet.has(n.node_id)).length;
  const onlineCount = policy.nodes.filter((n) => !revokedSet.has(n.node_id) && state.peerMeta[n.node_id]?.online).length;
  el("statPeers").textContent = `${onlineCount} / ${authorizedCount}`;

  const exitNodeId = policy.exit_policy.default_exit_node;
  const exitEl = el("statActiveExit");
  exitEl.textContent = "";
  if (exitNodeId) {
    exitEl.appendChild(makeBadge(getNodeName(exitNodeId), "ok"));
    exitEl.appendChild(
      makeBadge(
        EXIT_MODE_LABELS[policy.exit_policy.exit_mode] || policy.exit_policy.exit_mode,
        policy.exit_policy.exit_mode === "openwrt_passthrough" ? "info" : "neutral"
      )
    );
  } else {
    exitEl.appendChild(makeBadge("未设置", "neutral"));
  }

  el("statMode").textContent = modeLabel;
  el("revokedCountBadge").textContent = `已吊销: ${policy.revoked_nodes.length}`;
}

function renderNodesTable() {
  const policy = state.policy;
  const tbody = el("nodesTableBody");
  if (!policy || !tbody) return;
  tbody.textContent = "";

  const revokedSet = new Set(policy.revoked_nodes);
  const exitCandidates = policy.nodes.filter((n) => !revokedSet.has(n.node_id));

  for (const node of policy.nodes) {
    const isRevoked = revokedSet.has(node.node_id);
    const meta = state.peerMeta[node.node_id] || {
      ipv4: "100.64.x.x",
      ipv6: "fd..",
      nat: "待探测",
      rttMs: null,
      hops: 0,
      online: false,
    };

    const tr = document.createElement("tr");
    if (isRevoked) tr.className = "row-revoked";

    // Name / ID
    const tdName = document.createElement("td");
    const nameDiv = document.createElement("div");
    nameDiv.className = "node-name";
    nameDiv.textContent = node.name;
    if (policy.exit_policy.default_exit_node === node.node_id && !isRevoked) {
      nameDiv.appendChild(document.createTextNode(" "));
      nameDiv.appendChild(makeBadge("默认出口", "ok"));
    }
    if (isRevoked) {
      nameDiv.appendChild(document.createTextNode(" "));
      nameDiv.appendChild(makeBadge("已吊销", "danger"));
    }
    const idDiv = document.createElement("div");
    idDiv.className = "node-sub";
    idDiv.textContent = shortHex(node.node_id, 10, 6);
    idDiv.title = node.node_id;
    tdName.appendChild(nameDiv);
    tdName.appendChild(idDiv);
    tr.appendChild(tdName);

    // Dual-stack IP
    const tdIp = document.createElement("td");
    const ip4 = document.createElement("div");
    ip4.className = "mono";
    ip4.textContent = meta.ipv4;
    const ip6 = document.createElement("div");
    ip6.className = "node-sub";
    ip6.textContent = meta.ipv6;
    tdIp.appendChild(ip4);
    tdIp.appendChild(ip6);
    tr.appendChild(tdIp);

    // Roles
    const tdRoles = document.createElement("td");
    const roleWrap = document.createElement("div");
    roleWrap.className = "roles-cell";
    for (const r of node.roles) {
      roleWrap.appendChild(makeBadge(ROLE_LABELS[r] || r, r === "exit_node" ? "info" : "neutral"));
    }
    tdRoles.appendChild(roleWrap);
    tr.appendChild(tdRoles);

    // NAT Type
    const tdNat = document.createElement("td");
    tdNat.textContent = meta.nat;
    tr.appendChild(tdNat);

    // RTT / Relay hop
    const tdRtt = document.createElement("td");
    if (!meta.online) {
      tdRtt.appendChild(makeBadge("离线", "neutral"));
    } else if (meta.hops > 0) {
      tdRtt.appendChild(makeBadge(`${meta.rttMs ?? "?"} ms · ${meta.hops} 跳中继`, "warn"));
    } else {
      tdRtt.appendChild(makeBadge(`${meta.rttMs ?? "?"} ms · 直连`, "ok"));
    }
    tr.appendChild(tdRtt);

    // Per-node exit override dropdown
    const tdOverride = document.createElement("td");
    const sel = document.createElement("select");
    sel.disabled = isRevoked;
    const optDefault = document.createElement("option");
    optDefault.value = "";
    optDefault.textContent = "跟随全局默认";
    sel.appendChild(optDefault);
    for (const cand of exitCandidates) {
      if (cand.node_id === node.node_id) continue;
      const opt = document.createElement("option");
      opt.value = cand.node_id;
      opt.textContent = cand.name;
      sel.appendChild(opt);
    }
    sel.value = policy.exit_policy.per_node_exit[node.node_id] || "";
    sel.addEventListener("change", () => {
      const next = setPerNodeExit(state.policy, node.node_id, sel.value || null);
      const targetName = sel.value ? getNodeName(sel.value) : "跟随全局默认";
      persistPolicy(next, `更新节点 ${node.name} 出口覆写为「${targetName}」`);
    });
    tdOverride.appendChild(sel);
    tr.appendChild(tdOverride);

    // Actions: Authorize / Revoke
    const tdAct = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = isRevoked ? "btn btn-ok btn-sm" : "btn btn-danger btn-sm";
    btn.textContent = isRevoked ? "恢复授权" : "一键吊销";
    btn.addEventListener("click", () => {
      if (isRevoked) {
        const next = authorizeNode(state.policy, node);
        persistPolicy(next, `恢复授权节点 ${node.name}`);
      } else {
        const next = revokeNode(state.policy, node.node_id);
        persistPolicy(next, `吊销节点 ${node.name}`);
      }
    });
    tdAct.appendChild(btn);
    tr.appendChild(tdAct);

    tbody.appendChild(tr);
  }
}

function renderExitControls() {
  const policy = state.policy;
  if (!policy) return;

  const sel = el("selectDefaultExit");
  sel.textContent = "";
  const optNone = document.createElement("option");
  optNone.value = "";
  optNone.textContent = "（不启用全局出口）";
  sel.appendChild(optNone);

  const revokedSet = new Set(policy.revoked_nodes);
  for (const node of policy.nodes) {
    if (revokedSet.has(node.node_id)) continue;
    const opt = document.createElement("option");
    opt.value = node.node_id;
    const isExit = node.roles.includes("exit_node");
    opt.textContent = `${node.name}${isExit ? " [出口节点]" : ""}`;
    sel.appendChild(opt);
  }
  sel.value = policy.exit_policy.default_exit_node || "";

  const mode = policy.exit_policy.exit_mode;
  const radioPassthrough = document.querySelector('input[name="exitMode"][value="openwrt_passthrough"]');
  const radioSplit = document.querySelector('input[name="exitMode"][value="builtin_split"]');
  if (radioPassthrough) radioPassthrough.checked = mode === "openwrt_passthrough";
  if (radioSplit) radioSplit.checked = mode === "builtin_split";
  el("cardModePassthrough").classList.toggle("active", mode === "openwrt_passthrough");
  el("cardModeSplit").classList.toggle("active", mode === "builtin_split");

  el("toggleFollowDns").checked = Boolean(policy.dns_policy.follow_exit_dns);
  el("inputUpstreamDns").value = policy.dns_policy.upstream_dns || "";
}

function renderCryptoPreview() {
  const badge = el("keyStatusBadge");
  if (state.rootKeyPair) {
    badge.textContent = `内存密钥已就绪 (${shortHex(state.rootKeyPair.publicKeyHex, 6, 4)})`;
    badge.className = "badge badge-ok";
  } else {
    badge.textContent = state.ed25519Ok === false ? "浏览器不支持 Ed25519" : "未加载 Root 密钥";
    badge.className = state.ed25519Ok === false ? "badge badge-danger" : "badge badge-neutral";
  }

  const preview = el("txtCanonicalPreview");
  if (!state.policy) {
    preview.value = "";
    return;
  }
  preview.value = state.signedPolicy
    ? JSON.stringify(state.signedPolicy, null, 2)
    : canonicalPolicyJson(state.policy);
}

function renderAll() {
  renderOverview();
  renderNodesTable();
  renderExitControls();
  renderCryptoPreview();
}

function wireEvents() {
  el("btnRefresh").addEventListener("click", () => {
    appendLog("info", "手动刷新后端状态与策略…");
    loadFromDaemon();
  });

  el("btnToggleMode").addEventListener("click", () => {
    state.mode = state.mode === "mesh_internal" ? "zero_knowledge_public" : "mesh_internal";
    appendLog("info", `面板运行模式已切换为：${MODE_LABELS[state.mode]}`);
    renderOverview();
  });

  for (const radio of document.querySelectorAll('input[name="exitMode"]')) {
    radio.addEventListener("change", () => {
      el("cardModePassthrough").classList.toggle("active", radio.value === "openwrt_passthrough" && radio.checked);
      el("cardModeSplit").classList.toggle("active", radio.value === "builtin_split" && radio.checked);
    });
  }

  el("btnApplyExitPolicy").addEventListener("click", () => {
    if (!state.policy) return;
    const defaultExit = el("selectDefaultExit").value || null;
    const checkedRadio = document.querySelector('input[name="exitMode"]:checked');
    const exitMode = checkedRadio ? checkedRadio.value : "openwrt_passthrough";
    const followDns = el("toggleFollowDns").checked;
    const upstreamDns = el("inputUpstreamDns").value.trim() || null;

    let next = setDefaultExit(state.policy, defaultExit, exitMode);
    next = setDnsPolicy(next, { upstream_dns: upstreamDns, follow_exit_dns: followDns });
    persistPolicy(
      next,
      `更新出口策略：default=${defaultExit ? getNodeName(defaultExit) : "无"}, mode=${exitMode}, follow_exit_dns=${followDns}`
    );
  });

  el("btnClearExitOverrides").addEventListener("click", () => {
    if (!state.policy) return;
    const next = canonicalizePolicyDocument({
      ...state.policy,
      exit_policy: {
        ...state.policy.exit_policy,
        per_node_exit: {},
      },
    });
    persistPolicy(next, "清除全部单节点出口覆写");
  });

  el("btnGenRootKey").addEventListener("click", async () => {
    try {
      const pair = await generateRootKeyPair({ extractable: true });
      state.rootKeyPair = pair;
      state.ed25519Ok = true;
      appendLog("ok", `已生成内存 Ed25519 Root 密钥（公钥：${shortHex(pair.publicKeyHex, 10, 6)}，未落盘）`);
      renderCryptoPreview();
    } catch (err) {
      state.ed25519Ok = false;
      appendLog("error", `生成 Ed25519 密钥失败：${err.message}`);
      renderCryptoPreview();
    }
  });

  el("btnImportRootKey").addEventListener("click", async () => {
    const raw = el("inputPkcs8").value.trim();
    if (!raw) {
      appendLog("warn", "请先粘贴 PKCS#8 Base64 格式的 Ed25519 私钥");
      return;
    }
    try {
      const pair = await importRootKeyPairFromPkcs8(raw, { extractable: true });
      state.rootKeyPair = pair;
      state.ed25519Ok = true;
      el("inputPkcs8").value = "";
      appendLog("ok", `已导入内存 Ed25519 Root 密钥（公钥：${shortHex(pair.publicKeyHex, 10, 6)}）`);
      renderCryptoPreview();
    } catch (err) {
      appendLog("error", `导入 Ed25519 私钥失败：${err.message}`);
    }
  });

  el("btnClearRootKey").addEventListener("click", () => {
    state.rootKeyPair = null;
    state.signedPolicy = null;
    appendLog("info", "已清除浏览器内存中的 Ed25519 Root 密钥引用");
    renderCryptoPreview();
  });

  el("btnSignPolicy").addEventListener("click", async () => {
    if (!state.policy) return;
    if (!state.rootKeyPair) {
      appendLog("warn", "请先生成或导入内存 Ed25519 Root 密钥");
      return;
    }
    try {
      const signed = await signPolicyDocument(state.rootKeyPair, state.policy);
      state.signedPolicy = signed;
      appendLog("ok", `已完成 PolicyDocument 规范 JSON 签名（epoch=${signed.document.epoch}，sig=${shortHex(signed.signature, 10, 6)}）`);
      renderCryptoPreview();
    } catch (err) {
      appendLog("error", `签名失败：${err.message}`);
    }
  });

  el("btnCopyCanonical").addEventListener("click", async () => {
    const text = el("txtCanonicalPreview").value;
    try {
      await navigator.clipboard.writeText(text);
      appendLog("ok", "已复制规范化 JSON 到剪贴板");
    } catch (err) {
      appendLog("error", `复制失败：${err.message}`);
    }
  });

  el("btnEncryptSnapshot").addEventListener("click", async () => {
    const pass = el("inputSnapshotPass").value;
    if (!pass) {
      appendLog("warn", "请输入 AES-256-GCM 零知识快照口令");
      return;
    }
    const payload = state.signedPolicy ?? { document: state.policy, signature: null };
    try {
      const envelope = await encryptPolicySnapshot(payload, pass);
      el("txtSnapshotEnvelope").value = JSON.stringify(envelope, null, 2);
      appendLog("ok", "已本地加密生成 AES-256-GCM 不透明快照信封（可安全上传公网信箱）");
    } catch (err) {
      appendLog("error", `快照加密失败：${err.message}`);
    }
  });

  el("btnDecryptSnapshot").addEventListener("click", async () => {
    const pass = el("inputSnapshotPass").value;
    const raw = el("txtSnapshotEnvelope").value.trim();
    if (!pass || !raw) {
      appendLog("warn", "请输入口令并确保文本框包含 AES-256-GCM 快照信封 JSON");
      return;
    }
    try {
      const envelope = JSON.parse(raw);
      const decoded = await decryptPolicySnapshot(envelope, pass);
      const doc = decoded?.document ?? decoded;
      const canonical = canonicalizePolicyDocument(doc);
      state.policy = canonical;
      state.signedPolicy = decoded?.signature ? decoded : null;
      appendLog("ok", `快照解密与 GCM 完整性校验通过（epoch=${canonical.epoch}）`);
      renderAll();
    } catch (err) {
      appendLog("error", `快照解密失败：${err.message}`);
    }
  });

  // Log scroll protection
  const logBox = el("logContainer");
  logBox.addEventListener("scroll", () => {
    state.autoScroll = isNearBottom(logBox);
    updateScrollBadge();
  });

  el("btnToggleLogScroll").addEventListener("click", () => {
    if (!state.manualPauseScroll && !state.autoScroll) {
      state.autoScroll = true;
      logBox.scrollTop = logBox.scrollHeight;
    } else {
      state.manualPauseScroll = !state.manualPauseScroll;
      if (!state.manualPauseScroll) {
        state.autoScroll = true;
        logBox.scrollTop = logBox.scrollHeight;
      }
    }
    updateScrollBadge();
  });

  el("btnCopyLogs").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.logLines.join("\n"));
      appendLog("ok", `已复制全部 ${state.logLines.length} 条日志到剪贴板`);
    } catch (err) {
      appendLog("error", `复制日志失败：${err.message}`);
    }
  });

  el("btnClearLogs").addEventListener("click", () => {
    state.logLines = [];
    el("logContainer").textContent = "";
    appendLog("info", "已清空日志显示");
  });
}

async function init() {
  wireEvents();
  state.ed25519Ok = await isEd25519Supported();
  appendLog(
    state.ed25519Ok ? "ok" : "warn",
    state.ed25519Ok
      ? "WebCrypto Ed25519 与 AES-256-GCM 能力探测通过"
      : "当前浏览器不支持 WebCrypto Ed25519，仅可使用 AES-256-GCM 快照与策略预览"
  );
  await loadFromDaemon();
}

init();
