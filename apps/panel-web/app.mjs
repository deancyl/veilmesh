import {
  addSplitRule,
  addSubnetRoute,
  buildPolicyDocument,
  bumpEpoch,
  bytesToHex,
  canonicalPolicyJson,
  canonicalizePolicyDocument,
  decryptPolicySnapshot,
  encodeInviteUri,
  encryptPolicySnapshot,
  generateRootKeyPair,
  importRootKeyPairFromPkcs8,
  isEd25519Supported,
  parseInviteUri,
  removeSplitRule,
  removeSubnetRoute,
  revokeNode,
  authorizeNode,
  setDefaultExit,
  setDnsPolicy,
  setPerNodeExit,
  signInvite,
  signPolicyDocument,
  verifyInvite,
} from "./crypto.mjs";

const ROLE_LABELS = {
  client: "普通设备",
  exit_node: "出口节点",
  relay: "中继节点",
  panel: "控制台",
};

const EXIT_MODE_LABELS = {
  openwrt_passthrough: "路由器透明接管",
  builtin_split: "VeilMesh 内置分流",
};

const MODE_LABELS = {
  mesh_internal: "内网直连模式",
  zero_knowledge_public: "零知识公网模式",
};

const MATCH_TYPE_LABELS = {
  exact_domain: "精确域名",
  domain_suffix: "域名后缀",
  keyword: "关键词",
  cidr: "IP 网段",
};

const SPLIT_ACTION_LABELS = {
  direct: { text: "本地直连", variant: "ok" },
  openwrt_exit: { text: "走家里路由器出口", variant: "info" },
  stealth_outbound: { text: "隐蔽通道出站", variant: "warn" },
  block: { text: "拦截阻断", variant: "danger" },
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
      upstream_dns: "10.196.0.1:53",
      follow_exit_dns: true,
    },
    subnet_routes: [
      {
        cidr: "192.168.2.0/24",
        via_node_id: openwrtId,
        comment: "家里局域网：NAS 与路由器后台（演示）",
      },
    ],
    split_rules: [
      {
        match_type: "domain_suffix",
        pattern: "local.lan",
        action: "direct",
        priority: 10,
      },
      {
        match_type: "domain_suffix",
        pattern: "example.org",
        action: "openwrt_exit",
        priority: 100,
      },
    ],
  });

  const peerMeta = {
    [openwrtId]: { ipv4: "10.196.0.1", ipv6: "fd01:2345:6789::1", nat: "Cone (Public v6)", rttMs: 6, hops: 0, online: true },
    [winId]: { ipv4: "10.196.0.12", ipv6: "fd01:2345:6789::c", nat: "Full Cone", rttMs: 8, hops: 0, online: true },
    [macId]: { ipv4: "10.196.0.27", ipv6: "fd01:2345:6789::1b", nat: "Port Restricted", rttMs: 24, hops: 0, online: true },
    [phoneId]: { ipv4: "10.196.0.41", ipv6: "fd01:2345:6789::29", nat: "Symmetric (CGNAT)", rttMs: 62, hops: 1, online: true },
  };

  return { policy, peerMeta };
}

function createDemoDoctorReport() {
  return {
    platform: "openwrt-demo",
    dry_run: true,
    openclash_installed: true,
    openclash_mode: "Fake-IP",
    openclash_routing_mark: "0x162",
    so_mark: "0x162",
    tun_name: "vm0",
    checks: [
      {
        name: "fw4_nft",
        status: "ok",
        detail: "检测到 nftables fw4（演示示例）",
        remediation: null,
      },
      {
        name: "openclash",
        status: "ok",
        detail: "检测到 OpenClash（Fake-IP 模式，演示示例）",
        remediation: null,
      },
      {
        name: "openclash_routing_mark",
        status: "ok",
        detail: "so_mark (0x162) 与 OpenClash routing_mark 一致",
        remediation: null,
      },
      {
        name: "firewall_zone_lan",
        status: "warn",
        detail: "未检测到 vm0 加入 lan 区域（演示示例）",
        remediation: "将 vm0 加入 OpenWrt firewall lan 区域或放行 forward",
      },
      {
        name: "rp_filter",
        status: "ok",
        detail: "rp_filter=0/2 兼容非对称路由",
        remediation: null,
      },
      {
        name: "ip_forward",
        status: "ok",
        detail: "net.ipv4.ip_forward=1",
        remediation: null,
      },
      {
        name: "dnsmasq_localservice",
        status: "warn",
        detail: "localservice=1 可能拒绝来自虚拟内网（如 10.196.0.0/16）的 DNS 查询",
        remediation: "在 /etc/config/dhcp 中设置 option localservice '0'",
      },
    ],
  };
}

const DOCTOR_STATUS_LABELS = {
  ok: { text: "通过", variant: "ok" },
  warn: { text: "警告", variant: "warn" },
  fail: { text: "失败", variant: "danger" },
  skipped: { text: "跳过", variant: "neutral" },
};

const state = {
  connected: false,
  mode: "mesh_internal", // "mesh_internal" | "zero_knowledge_public"
  policy: null,
  signedPolicy: null,
  peerMeta: {},
  doctorReport: null,
  doctorIsDemo: true,
  routesSource: "policy", // "live" | "policy" | "demo"
  rootKeyPair: null, // Strictly in-memory only
  networkKeyHex: null, // Auto-generated 32-byte zero-knowledge key (nk), in-memory only
  ed25519Ok: null,
  autoScroll: true,
  manualPauseScroll: false,
  logLines: [],
};

function generateRandomNetworkKeyHex() {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function confirmAction(message) {
  if (typeof window !== "undefined" && typeof window.confirm === "function") {
    return window.confirm(message);
  }
  return true;
}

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
    state.routesSource = "policy";
    const liveDoctor = status?.openwrt_doctor ?? status?.doctor ?? null;
    if (liveDoctor && Array.isArray(liveDoctor.checks)) {
      state.doctorReport = liveDoctor;
      state.doctorIsDemo = false;
    } else {
      await refreshDoctorReport({ silent: true });
    }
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
    state.routesSource = "demo";
    state.doctorReport = createDemoDoctorReport();
    state.doctorIsDemo = true;
    const reason = err instanceof Error ? err.message : String(err);
    showBanner(`未检测到本地 VeilMesh node-daemon，已切换至只读/本地模拟演示数据。原因：${reason}`, true);
    appendLog("warn", `后端 API 不可用，已回退演示模式：${reason}`);
  }
  renderAll();
}

async function refreshDoctorReport({ silent = false } = {}) {
  try {
    const report = await fetchJson("/api/doctor");
    if (report && Array.isArray(report.checks)) {
      state.doctorReport = report;
      state.doctorIsDemo = Boolean(report.dry_run && report.platform === "openwrt-demo");
      if (!silent) {
        appendLog("ok", `已从 GET /api/doctor 刷新自检报告（检查项=${report.checks.length}，dry_run=${Boolean(report.dry_run)}）`);
      }
      renderDoctorReport();
      return;
    }
    throw new Error("/api/doctor 返回缺少 checks 数组");
  } catch (err) {
    state.doctorReport = createDemoDoctorReport();
    state.doctorIsDemo = true;
    if (!silent) {
      appendLog("warn", `GET /api/doctor 不可用，已回退演示示例：${err.message}`);
    }
    renderDoctorReport();
  }
}

async function syncRoutesFromDaemon() {
  if (!state.policy) return;
  try {
    const data = await fetchJson("/api/routes");
    const next = canonicalizePolicyDocument({
      ...state.policy,
      epoch: typeof data?.epoch === "number" ? data.epoch : state.policy.epoch,
      exit_policy: {
        default_exit_node:
          data?.default_exit_node !== undefined ? data.default_exit_node : state.policy.exit_policy.default_exit_node,
        per_node_exit:
          data?.per_node_exit && typeof data.per_node_exit === "object"
            ? data.per_node_exit
            : state.policy.exit_policy.per_node_exit,
        exit_mode: data?.exit_mode || state.policy.exit_policy.exit_mode,
      },
      dns_policy:
        data?.dns_policy && typeof data.dns_policy === "object" ? data.dns_policy : state.policy.dns_policy,
      subnet_routes: Array.isArray(data?.subnet_routes) ? data.subnet_routes : state.policy.subnet_routes,
      split_rules: Array.isArray(data?.split_rules) ? data.split_rules : state.policy.split_rules,
    });
    state.policy = next;
    state.routesSource = "live";
    appendLog(
      "ok",
      `已从 GET /api/routes 同步路由（subnet_routes=${next.subnet_routes.length}, split_rules=${next.split_rules.length}）`
    );
  } catch (err) {
    state.routesSource = state.connected ? "policy" : "demo";
    appendLog("warn", `GET /api/routes 不可用，保持当前视图数据：${err.message}`);
  }
  renderRoutingSection();
  renderExitControls();
  renderCryptoPreview();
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
      ipv4: "10.196.x.x",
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
        const ok = confirmAction(
          `确定要吊销设备「${node.name}」的入网权限吗？\n\n` +
            `影响：该设备将立即被移出虚拟内网，无法访问家里资源，也不能再作为出口节点。\n` +
            `如何撤回：随时可在本表格点击该设备的「恢复授权」按钮重新放行。`
        );
        if (!ok) return;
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

function showInviteResult(text, variant = "info") {
  const box = el("inviteResultBox");
  if (!box) return;
  if (!text) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.hidden = false;
  box.textContent = text;
  box.className = variant === "warn" || variant === "error" ? "notice-banner warn" : "notice-banner";
}

function renderDoctorReport() {
  const report = state.doctorReport ?? createDemoDoctorReport();
  const sourceBadge = el("doctorSourceBadge");
  if (sourceBadge) {
    sourceBadge.textContent = state.doctorIsDemo ? "演示示例（未连接 OpenWrt 探针）" : "实时探针";
    sourceBadge.className = state.doctorIsDemo ? "badge badge-warn" : "badge badge-ok";
  }

  const metaBar = el("doctorMetaBar");
  if (metaBar) {
    metaBar.textContent = "";
    metaBar.appendChild(makeBadge(`平台: ${report.platform || "unknown"}`, "neutral"));
    metaBar.appendChild(makeBadge(`TUN: ${report.tun_name || "vm0"}`, "neutral"));
    metaBar.appendChild(makeBadge(`so_mark: ${report.so_mark || "—"}`, "info"));
    metaBar.appendChild(
      makeBadge(
        `OpenClash: ${report.openclash_installed ? report.openclash_mode || "已安装" : "未安装"}`,
        report.openclash_installed ? "info" : "neutral"
      )
    );
    if (report.openclash_routing_mark) {
      metaBar.appendChild(makeBadge(`routing_mark: ${report.openclash_routing_mark}`, "neutral"));
    }
  }

  const tbody = el("doctorChecksBody");
  if (!tbody) return;
  tbody.textContent = "";

  const checks = Array.isArray(report.checks) ? report.checks : [];
  for (const check of checks) {
    const tr = document.createElement("tr");

    const tdName = document.createElement("td");
    tdName.className = "mono";
    tdName.textContent = check.name;
    tr.appendChild(tdName);

    const tdStatus = document.createElement("td");
    const st = DOCTOR_STATUS_LABELS[check.status] || { text: String(check.status || "未知"), variant: "neutral" };
    tdStatus.appendChild(makeBadge(st.text, st.variant));
    tr.appendChild(tdStatus);

    const tdDetail = document.createElement("td");
    const detailDiv = document.createElement("div");
    detailDiv.textContent = check.detail || "—";
    tdDetail.appendChild(detailDiv);
    if (check.remediation) {
      const remDiv = document.createElement("div");
      remDiv.className = "node-sub";
      remDiv.textContent = `建议：${check.remediation}`;
      tdDetail.appendChild(remDiv);
    }
    tr.appendChild(tdDetail);

    tbody.appendChild(tr);
  }
}

function renderRoutingSection() {
  const policy = state.policy;
  if (!policy) return;

  const routesBadge = el("routesSourceBadge");
  if (routesBadge) {
    if (state.routesSource === "live") {
      routesBadge.textContent = "实时 /api/routes";
      routesBadge.className = "badge badge-ok";
    } else if (state.routesSource === "demo") {
      routesBadge.textContent = "演示数据";
      routesBadge.className = "badge badge-warn";
    } else {
      routesBadge.textContent = "随策略同步";
      routesBadge.className = "badge badge-info";
    }
  }

  // Populate next-hop node selector
  const viaSel = el("selectSubnetVia");
  if (viaSel) {
    const prevVal = viaSel.value;
    viaSel.textContent = "";
    const revokedSet = new Set(policy.revoked_nodes);
    for (const node of policy.nodes) {
      if (revokedSet.has(node.node_id)) continue;
      const opt = document.createElement("option");
      opt.value = node.node_id;
      opt.textContent = node.name;
      viaSel.appendChild(opt);
    }
    if (prevVal && Array.from(viaSel.options).some((o) => o.value === prevVal)) {
      viaSel.value = prevVal;
    }
  }

  // Render subnet_routes
  const subnetRoutes = Array.isArray(policy.subnet_routes) ? policy.subnet_routes : [];
  el("subnetCountBadge").textContent = `${subnetRoutes.length} 条`;
  const subnetBody = el("subnetRoutesBody");
  subnetBody.textContent = "";
  if (subnetRoutes.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "node-sub";
    td.textContent = "暂无子网路由，可在上方添加 CIDR 与下一跳节点。";
    tr.appendChild(td);
    subnetBody.appendChild(tr);
  } else {
    for (const rule of subnetRoutes) {
      const tr = document.createElement("tr");
      const tdCidr = document.createElement("td");
      tdCidr.className = "mono";
      tdCidr.textContent = rule.cidr;
      const tdVia = document.createElement("td");
      tdVia.textContent = getNodeName(rule.via_node_id);
      tdVia.title = rule.via_node_id;
      const tdComment = document.createElement("td");
      tdComment.textContent = rule.comment || "—";
      const tdAct = document.createElement("td");
      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-danger btn-sm";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", () => {
        const next = removeSubnetRoute(state.policy, rule.cidr);
        persistPolicy(next, `删除子网路由 ${rule.cidr}`);
      });
      tdAct.appendChild(btnDel);
      tr.appendChild(tdCidr);
      tr.appendChild(tdVia);
      tr.appendChild(tdComment);
      tr.appendChild(tdAct);
      subnetBody.appendChild(tr);
    }
  }

  // Render split_rules
  const splitRules = Array.isArray(policy.split_rules) ? policy.split_rules : [];
  el("splitCountBadge").textContent = `${splitRules.length} 条`;
  const splitBody = el("splitRulesBody");
  splitBody.textContent = "";
  if (splitRules.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "node-sub";
    td.textContent = "暂无分流规则，可在上方添加域名/关键词/CIDR 规则。";
    tr.appendChild(td);
    splitBody.appendChild(tr);
  } else {
    splitRules.forEach((rule, idx) => {
      const tr = document.createElement("tr");
      const tdPri = document.createElement("td");
      tdPri.className = "mono";
      tdPri.textContent = String(rule.priority);
      const tdType = document.createElement("td");
      tdType.textContent = MATCH_TYPE_LABELS[rule.match_type] || rule.match_type;
      const tdPat = document.createElement("td");
      tdPat.className = "mono";
      tdPat.textContent = rule.pattern;
      const tdAction = document.createElement("td");
      const actInfo = SPLIT_ACTION_LABELS[rule.action] || { text: rule.action, variant: "neutral" };
      tdAction.appendChild(makeBadge(actInfo.text, actInfo.variant));
      const tdAct = document.createElement("td");
      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "btn btn-danger btn-sm";
      btnDel.textContent = "删除";
      btnDel.addEventListener("click", () => {
        const next = removeSplitRule(state.policy, idx);
        persistPolicy(next, `删除分流规则 ${rule.match_type}:${rule.pattern}`);
      });
      tdAct.appendChild(btnDel);
      tr.appendChild(tdPri);
      tr.appendChild(tdType);
      tr.appendChild(tdPat);
      tr.appendChild(tdAction);
      tr.appendChild(tdAct);
      splitBody.appendChild(tr);
    });
  }
}

function renderAll() {
  renderOverview();
  renderNodesTable();
  renderRoutingSection();
  renderExitControls();
  renderCryptoPreview();
  renderDoctorReport();
}

function wireEvents() {
  el("btnRefresh").addEventListener("click", () => {
    appendLog("info", "手动刷新后端状态与策略…");
    loadFromDaemon();
  });

  el("btnSyncRoutes")?.addEventListener("click", () => {
    appendLog("info", "同步 GET /api/routes 路由表与分流规则…");
    syncRoutesFromDaemon();
  });

  el("btnRefreshDoctor")?.addEventListener("click", () => {
    appendLog("info", "刷新 GET /api/doctor 自检报告…");
    refreshDoctorReport();
  });

  el("btnAddSubnetRoute")?.addEventListener("click", () => {
    if (!state.policy) return;
    const cidr = el("inputSubnetCidr").value.trim();
    const viaNodeId = el("selectSubnetVia").value;
    const comment = el("inputSubnetComment").value.trim() || null;
    try {
      const next = addSubnetRoute(state.policy, { cidr, via_node_id: viaNodeId, comment });
      el("inputSubnetCidr").value = "";
      el("inputSubnetComment").value = "";
      persistPolicy(next, `添加子网路由 ${cidr} -> ${getNodeName(viaNodeId)}`);
    } catch (err) {
      appendLog("error", `添加子网路由失败：${err.message}`);
      showBanner(`添加子网路由失败：${err.message}`, true);
    }
  });

  el("btnAddSplitRule")?.addEventListener("click", () => {
    if (!state.policy) return;
    const match_type = el("selectSplitMatchType").value;
    const pattern = el("inputSplitPattern").value.trim();
    const action = el("selectSplitAction").value;
    const priority = Number(el("inputSplitPriority").value);
    try {
      const next = addSplitRule(state.policy, { match_type, pattern, action, priority });
      el("inputSplitPattern").value = "";
      persistPolicy(next, `添加分流规则 ${match_type}:${pattern} -> ${action}`);
    } catch (err) {
      appendLog("error", `添加分流规则失败：${err.message}`);
      showBanner(`添加分流规则失败：${err.message}`, true);
    }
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

    const targetName = defaultExit ? getNodeName(defaultExit) : "不启用全局出口（仅内网互通）";
    const modeName = EXIT_MODE_LABELS[exitMode] || exitMode;
    const ok = confirmAction(
      `确定要发布新的全网出口设置（版本号将自动 +1）吗？\n\n` +
        `• 全局默认出口：${targetName}\n` +
        `• 出口工作方式：${modeName}\n` +
        `• 跟随出口 DNS：${followDns ? "开启（防 DNS 泄露）" : "关闭"}\n\n` +
        `影响：全网未单独指定出口的设备都会同步切换到该设置。\n` +
        `如何撤回：随时可将默认出口改回「不启用全局出口」后重新发布即可恢复。`
    );
    if (!ok) return;

    let next = setDefaultExit(state.policy, defaultExit, exitMode);
    next = setDnsPolicy(next, { upstream_dns: upstreamDns, follow_exit_dns: followDns });
    persistPolicy(
      next,
      `更新出口策略：default=${defaultExit ? getNodeName(defaultExit) : "无"}, mode=${exitMode}, follow_exit_dns=${followDns}`
    );
  });

  el("btnClearExitOverrides").addEventListener("click", () => {
    if (!state.policy) return;
    const ok = confirmAction(
      "确定要清除所有设备的单独出口设置吗？\n\n" +
        "影响：全部设备都将改为跟随上方的「全网默认出口设备」。\n" +
        "如何撤回：可在设备列表的「单台设备出口设置」下拉框中重新单独指定。"
    );
    if (!ok) return;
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
      state.networkKeyHex = generateRandomNetworkKeyHex();
      state.ed25519Ok = true;
      appendLog(
        "ok",
        `已生成内存网络总钥匙（公钥：${shortHex(pair.publicKeyHex, 10, 6)}，同时生成 32 字节零知识密钥 nk，均未落盘）`
      );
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
      if (!state.networkKeyHex) {
        state.networkKeyHex = generateRandomNetworkKeyHex();
      }
      state.ed25519Ok = true;
      el("inputPkcs8").value = "";
      appendLog("ok", `已导入内存 Ed25519 Root 密钥（公钥：${shortHex(pair.publicKeyHex, 10, 6)}）`);
      renderCryptoPreview();
    } catch (err) {
      appendLog("error", `导入 Ed25519 私钥失败：${err.message}`);
    }
  });

  el("btnClearRootKey").addEventListener("click", () => {
    if (!state.rootKeyPair && !state.networkKeyHex) {
      appendLog("info", "当前浏览器内存中没有已加载的总钥匙");
      return;
    }
    const ok = confirmAction(
      "确定要清除浏览器内存中的网络总钥匙（Ed25519 私钥）和临时零知识密钥吗？\n\n" +
        "影响：清除后无法继续签名策略或生成同网邀请码（已经入网的设备仍可正常互通）。\n" +
        "如何撤回：如果此前未导出 PKCS#8 私钥备份，清除后将无法找回原钥匙；需备份请先点「取消」。"
    );
    if (!ok) return;
    state.rootKeyPair = null;
    state.networkKeyHex = null;
    state.signedPolicy = null;
    appendLog("info", "已清除浏览器内存中的 Ed25519 Root 密钥与零知识密钥引用");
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

  // 30-second Join Invite URI controls
  el("btnGenerateInvite").addEventListener("click", async () => {
    const badge = el("inviteStatusBadge");
    if (!state.rootKeyPair) {
      const msg = "请先点上方「① 生成网络总钥匙（仅存内存）」或在高级工具中导入已有私钥";
      badge.textContent = "缺少总钥匙";
      badge.className = "badge badge-warn";
      showInviteResult(msg, "warn");
      appendLog("warn", msg);
      return;
    }
    if (!state.networkKeyHex) {
      state.networkKeyHex = generateRandomNetworkKeyHex();
    }
    const rdv = el("inputInviteRdv").value.trim();
    const netName = el("inputInviteName").value.trim() || null;
    const sidInput = el("inputInviteShortId").value.trim() || null;
    const spkInput = el("inputInviteSpk")?.value.trim() || null;
    const sniInput = el("inputInviteSni")?.value.trim() || null;
    const ttl = Number(el("selectInviteExpiry").value);
    const expiry_sec = ttl === 0 ? 0 : Math.floor(Date.now() / 1000) + ttl;
    try {
      const invite = await signInvite(state.rootKeyPair, {
        rendezvous_addr: rdv,
        short_id: sidInput,
        expiry_sec,
        network_name: netName,
        server_pubkey: spkInput,
        sni: sniInput,
        network_key: state.networkKeyHex,
      });
      const uri = encodeInviteUri(invite);
      el("txtInviteUri").value = uri;
      el("inputInviteShortId").value = invite.short_id;
      badge.textContent = "已签名生成（真零知识）";
      badge.className = "badge badge-ok";
      const expText = expiry_sec === 0 ? "永不过期" : new Date(expiry_sec * 1000).toLocaleString("zh-CN");
      const extraParts = ["真零知识 nk 已内置"];
      if (invite.server_pubkey) extraParts.push(`spk=${shortHex(invite.server_pubkey, 6, 4)}`);
      if (invite.sni) extraParts.push(`伪装域名=${invite.sni}`);
      const extraSuffix = ` · ${extraParts.join(" · ")}`;
      showInviteResult(
        `已生成邀请链接：网络=${shortHex(invite.network_id, 8, 6)} · 打洞服务器=${invite.rendezvous_addr} · 口令=${invite.short_id}${extraSuffix} · 有效期=${expText}`,
        "info"
      );
      appendLog("ok", `已生成 veilmesh://join 真零知识邀请链接（sid=${invite.short_id}，含 32 字节随机 nk，私钥仅保留内存）`);
    } catch (err) {
      badge.textContent = "生成失败";
      badge.className = "badge badge-danger";
      showInviteResult(`生成失败：${err.message}`, "error");
      appendLog("error", `生成邀请链接失败：${err.message}`);
    }
  });

  el("btnCopyInvite").addEventListener("click", async () => {
    const uri = el("txtInviteUri").value.trim();
    if (!uri) {
      showInviteResult("暂无可复制的邀请链接", "warn");
      return;
    }
    try {
      await navigator.clipboard.writeText(uri);
      appendLog("ok", "已复制 veilmesh://join 邀请链接到剪贴板");
    } catch (err) {
      showInviteResult(`复制失败：${err.message}`, "error");
      appendLog("error", `复制邀请链接失败：${err.message}`);
    }
  });

  el("btnVerifyInvite").addEventListener("click", async () => {
    const badge = el("inviteStatusBadge");
    const raw = el("txtInviteUri").value.trim();
    if (!raw) {
      badge.textContent = "内容为空";
      badge.className = "badge badge-warn";
      showInviteResult("请先生成或粘贴 veilmesh://join?... 邀请链接", "warn");
      return;
    }
    try {
      const parsed = parseInviteUri(raw);
      await verifyInvite(parsed);
      badge.textContent = "验签通过";
      badge.className = "badge badge-ok";
      const expText =
        parsed.expiry_sec === 0 ? "永不过期" : new Date(parsed.expiry_sec * 1000).toLocaleString("zh-CN");
      showInviteResult(
        `验证通过：net=${shortHex(parsed.network_id, 8, 6)} · name=${parsed.network_name || "（未命名）"} · rdv=${parsed.rendezvous_addr} · sid=${parsed.short_id} · 有效期=${expText}`,
        "info"
      );
      appendLog("ok", `邀请链接解析与 Ed25519 验签通过（sid=${parsed.short_id}）`);
    } catch (err) {
      badge.textContent = "验证失败";
      badge.className = "badge badge-danger";
      showInviteResult(`验证失败：${err.message}`, "error");
      appendLog("error", `邀请链接验证失败：${err.message}`);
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
