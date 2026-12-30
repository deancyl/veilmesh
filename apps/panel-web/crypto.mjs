// VeilMesh Panel WebCrypto & Canonical PolicyDocument Helpers
// Pure ES module (zero dependencies, browser & Node.js >= 20 WebCrypto compatible).
//
// Schema strictly mirrors `crates/core-identity/src/policy.rs`:
// PolicyDocument: { network_id, epoch, issued_at, nodes, revoked_nodes, exit_policy, dns_policy, subnet_routes, split_rules }
// SignedPolicyDocument: { document, signature }

export const POLICY_DOMAIN = "veilmesh-policy-v1";
export const INVITE_DOMAIN = "veilmesh-invite-v1";
export const NETWORK_ID_DOMAIN = "veilmesh-network-id-v1";
export const INVITE_URI_PREFIX = "veilmesh://join?";
export const EXIT_MODES = Object.freeze(["openwrt_passthrough", "builtin_split"]);
export const NODE_ROLES = Object.freeze(["client", "exit_node", "relay", "panel"]);
export const SPLIT_MATCH_TYPES = Object.freeze(["exact_domain", "domain_suffix", "keyword", "cidr"]);
export const SPLIT_ACTIONS = Object.freeze(["direct", "openwrt_exit", "stealth_outbound", "block"]);
export const GROUP_ACL_ACTIONS = Object.freeze(["allow", "deny"]);

const HEX8_RE = /^[0-9a-fA-F]{16}$/;
const HEX32_RE = /^[0-9a-fA-F]{64}$/;
const HEX64_RE = /^[0-9a-fA-F]{128}$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("当前环境不支持 WebCrypto (crypto.subtle)，请使用现代浏览器（HTTPS 或 localhost）或 Node.js >= 20。");
  }
  return subtle;
}

export function isHex32(value) {
  return typeof value === "string" && HEX32_RE.test(value);
}

export function isHex64(value) {
  return typeof value === "string" && HEX64_RE.test(value);
}

export function normalizeHex32(value, fieldName = "hex32") {
  if (!isHex32(value)) {
    throw new Error(`${fieldName} 必须是 64 位十六进制字符串 (32 字节)`);
  }
  return value.toLowerCase();
}

export function normalizeHex64(value, fieldName = "hex64") {
  if (!isHex64(value)) {
    throw new Error(`${fieldName} 必须是 128 位十六进制字符串 (64 字节)`);
  }
  return value.toLowerCase();
}

export function bytesToHex(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < view.length; i += 1) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("无效的十六进制字符串");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (typeof Buffer !== "undefined") {
    return Buffer.from(view).toString("base64");
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < view.length; i += chunkSize) {
    binary += String.fromCharCode(...view.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string") {
    throw new Error("无效的 Base64 字符串");
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function nowUnixSeconds() {
  return Math.floor(Date.now() / 1000);
}

function assertNonNegativeSafeInt(value, fieldName) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${fieldName} 必须是非负整数`);
  }
}

function normalizeNodeEntry(entry, index = 0) {
  if (!entry || typeof entry !== "object") {
    throw new Error(`nodes[${index}] 必须是对象`);
  }
  const node_id = normalizeHex32(entry.node_id, `nodes[${index}].node_id`);
  const x25519_pub = normalizeHex32(entry.x25519_pub, `nodes[${index}].x25519_pub`);
  if (typeof entry.name !== "string" || entry.name.trim().length === 0) {
    throw new Error(`nodes[${index}].name 不能为空`);
  }
  const rawRoles = Array.isArray(entry.roles) ? entry.roles : [];
  const roles = [];
  for (const r of rawRoles) {
    if (!NODE_ROLES.includes(r)) {
      throw new Error(`nodes[${index}].roles 包含未知角色: ${String(r)}`);
    }
    if (!roles.includes(r)) {
      roles.push(r);
    }
  }
  // Exact field order matching Rust `NodeEntry`
  return {
    node_id,
    x25519_pub,
    name: entry.name.trim(),
    roles,
  };
}

function normalizeCidr(value, fieldName = "cidr") {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`${fieldName} 不能为空`);
  }
  const trimmed = value.trim();
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1 || trimmed.indexOf("/", slashIdx + 1) !== -1) {
    throw new Error(`${fieldName} 必须是有效的 CIDR 格式（如 192.168.10.0/24 或 fd00::/48）`);
  }
  const addr = trimmed.slice(0, slashIdx);
  const prefixStr = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixStr)) {
    throw new Error(`${fieldName} 掩码长度必须是非负整数`);
  }
  const prefix = Number(prefixStr);
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(addr) && addr.split(".").every((o) => Number(o) >= 0 && Number(o) <= 255);
  const isIpv6 = addr.includes(":") && /^[0-9a-fA-F:]+$/.test(addr);
  if (isIpv4) {
    if (prefix < 0 || prefix > 32) {
      throw new Error(`${fieldName} IPv4 掩码长度必须在 0..32 之间`);
    }
    return `${addr}/${prefix}`;
  }
  if (isIpv6) {
    if (prefix < 0 || prefix > 128) {
      throw new Error(`${fieldName} IPv6 掩码长度必须在 0..128 之间`);
    }
    return `${addr.toLowerCase()}/${prefix}`;
  }
  throw new Error(`${fieldName} 不是有效的 IPv4/IPv6 CIDR: ${trimmed}`);
}

function normalizeSubnetRouteRule(rule, index = 0) {
  if (!rule || typeof rule !== "object") {
    throw new Error(`subnet_routes[${index}] 必须是对象`);
  }
  const cidr = normalizeCidr(rule.cidr, `subnet_routes[${index}].cidr`);
  const via_node_id = normalizeHex32(rule.via_node_id, `subnet_routes[${index}].via_node_id`);
  const comment =
    rule.comment === null || rule.comment === undefined || String(rule.comment).trim() === ""
      ? null
      : String(rule.comment).trim();
  // Exact field order matching Rust `SubnetRouteRule`
  return {
    cidr,
    via_node_id,
    comment,
  };
}

function normalizeSplitRule(rule, index = 0) {
  if (!rule || typeof rule !== "object") {
    throw new Error(`split_rules[${index}] 必须是对象`);
  }
  const match_type = String(rule.match_type ?? "").trim();
  if (!SPLIT_MATCH_TYPES.includes(match_type)) {
    throw new Error(`split_rules[${index}].match_type 必须是 ${SPLIT_MATCH_TYPES.join(" / ")}`);
  }
  if (typeof rule.pattern !== "string" || rule.pattern.trim().length === 0) {
    throw new Error(`split_rules[${index}].pattern 不能为空`);
  }
  const pattern = match_type === "cidr"
    ? normalizeCidr(rule.pattern, `split_rules[${index}].pattern`)
    : rule.pattern.trim();
  const action = String(rule.action ?? "").trim();
  if (!SPLIT_ACTIONS.includes(action)) {
    throw new Error(`split_rules[${index}].action 必须是 ${SPLIT_ACTIONS.join(" / ")}`);
  }
  const priority = rule.priority ?? 100;
  if (typeof priority !== "number" || !Number.isInteger(priority) || priority < 0 || priority > 65535) {
    throw new Error(`split_rules[${index}].priority 必须是 0..65535 的整数`);
  }
  // Exact field order matching Rust `SplitRouteRule`
  return {
    match_type,
    pattern,
    action,
    priority,
  };
}

function normalizeGroupList(groups) {
  const raw = Array.isArray(groups)
    ? groups
    : typeof groups === "string"
      ? groups.split(/[,，\s]+/)
      : [];
  const out = [];
  for (const g of raw) {
    const trimmed = String(g ?? "").trim();
    if (trimmed && !out.includes(trimmed)) {
      out.push(trimmed);
    }
  }
  return out;
}

function normalizeGroupAclRule(rule, index = 0) {
  if (!rule || typeof rule !== "object") {
    throw new Error(`group_acls[${index}] 必须是对象`);
  }
  const name = String(rule.name ?? "").trim();
  if (!name) {
    throw new Error(`group_acls[${index}].name 不能为空`);
  }
  const src_group = String(rule.src_group ?? "").trim();
  if (!src_group) {
    throw new Error(`group_acls[${index}].src_group 不能为空（可用 * 表示全部）`);
  }
  const dst_group = String(rule.dst_group ?? "").trim();
  if (!dst_group) {
    throw new Error(`group_acls[${index}].dst_group 不能为空（可用 * 表示全部）`);
  }
  const rawPorts = Array.isArray(rule.ports) ? rule.ports : [];
  const ports = [];
  for (const p of rawPorts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 1 || n > 65535) {
      throw new Error(`group_acls[${index}].ports 必须是 1..65535 的整数`);
    }
    if (!ports.includes(n)) {
      ports.push(n);
    }
  }
  const action = String(rule.action ?? "").trim();
  if (!GROUP_ACL_ACTIONS.includes(action)) {
    throw new Error(`group_acls[${index}].action 必须是 ${GROUP_ACL_ACTIONS.join(" / ")}`);
  }
  const priority = rule.priority ?? 100;
  if (typeof priority !== "number" || !Number.isInteger(priority) || priority < 0 || priority > 65535) {
    throw new Error(`group_acls[${index}].priority 必须是 0..65535 的整数`);
  }
  // Exact field order matching Rust `GroupAclRule`
  return {
    name,
    src_group,
    dst_group,
    ports,
    action,
    priority,
  };
}

/**
 * Validate and canonicalize a PolicyDocument so field order, BTreeSet sorting,
 * and BTreeMap key sorting match Rust `serde_json::to_vec(&PolicyDocument)`.
 */
export function canonicalizePolicyDocument(doc) {
  if (!doc || typeof doc !== "object") {
    throw new Error("PolicyDocument 必须是对象");
  }
  const network_id = normalizeHex32(doc.network_id, "network_id");
  assertNonNegativeSafeInt(doc.epoch, "epoch");
  assertNonNegativeSafeInt(doc.issued_at, "issued_at");

  if (!Array.isArray(doc.nodes)) {
    throw new Error("nodes 必须是数组");
  }
  const nodes = doc.nodes.map((n, i) => normalizeNodeEntry(n, i));

  const rawRevoked = doc.revoked_nodes ?? [];
  if (!Array.isArray(rawRevoked)) {
    throw new Error("revoked_nodes 必须是数组");
  }
  const revokedSet = new Set(rawRevoked.map((id, i) => normalizeHex32(id, `revoked_nodes[${i}]`)));
  const revoked_nodes = Array.from(revokedSet).sort();

  const rawExit = doc.exit_policy && typeof doc.exit_policy === "object" ? doc.exit_policy : {};
  const default_exit_node =
    rawExit.default_exit_node === null || rawExit.default_exit_node === undefined || rawExit.default_exit_node === ""
      ? null
      : normalizeHex32(rawExit.default_exit_node, "exit_policy.default_exit_node");

  const exit_mode = rawExit.exit_mode ?? "openwrt_passthrough";
  if (!EXIT_MODES.includes(exit_mode)) {
    throw new Error(`exit_policy.exit_mode 必须是 ${EXIT_MODES.join(" 或 ")}`);
  }

  const rawPerNode =
    rawExit.per_node_exit && typeof rawExit.per_node_exit === "object" && !Array.isArray(rawExit.per_node_exit)
      ? rawExit.per_node_exit
      : {};
  const per_node_exit = {};
  const sortedKeys = Object.keys(rawPerNode)
    .map((k) => normalizeHex32(k, "exit_policy.per_node_exit key"))
    .sort();
  // Map original keys case-insensitively to avoid silent drops
  const lowerLookup = new Map();
  for (const [k, v] of Object.entries(rawPerNode)) {
    lowerLookup.set(k.toLowerCase(), v);
  }
  for (const k of sortedKeys) {
    per_node_exit[k] = normalizeHex32(lowerLookup.get(k), `exit_policy.per_node_exit[${k}]`);
  }

  const rawDns = doc.dns_policy && typeof doc.dns_policy === "object" ? doc.dns_policy : {};
  const upstream_dns =
    rawDns.upstream_dns === null || rawDns.upstream_dns === undefined || String(rawDns.upstream_dns).trim() === ""
      ? null
      : String(rawDns.upstream_dns).trim();
  const follow_exit_dns = Boolean(rawDns.follow_exit_dns);

  const rawSubnetRoutes = doc.subnet_routes ?? [];
  if (!Array.isArray(rawSubnetRoutes)) {
    throw new Error("subnet_routes 必须是数组");
  }
  const subnet_routes = rawSubnetRoutes.map((r, i) => normalizeSubnetRouteRule(r, i));

  const rawSplitRules = doc.split_rules ?? [];
  if (!Array.isArray(rawSplitRules)) {
    throw new Error("split_rules 必须是数组");
  }
  const split_rules = rawSplitRules.map((r, i) => normalizeSplitRule(r, i));

  // Optional additive fields omitted when empty for 100% digest backward-compatibility.
  const rawNodeGroups =
    doc.node_groups && typeof doc.node_groups === "object" && !Array.isArray(doc.node_groups)
      ? doc.node_groups
      : {};
  const node_groups = {};
  const groupKeys = Object.keys(rawNodeGroups)
    .map((k) => normalizeHex32(k, "node_groups key"))
    .sort();
  const groupLookup = new Map();
  for (const [k, v] of Object.entries(rawNodeGroups)) {
    groupLookup.set(k.toLowerCase(), v);
  }
  for (const k of groupKeys) {
    const cleaned = normalizeGroupList(groupLookup.get(k));
    if (cleaned.length > 0) {
      node_groups[k] = cleaned;
    }
  }

  const rawGroupAcls = doc.group_acls ?? [];
  if (!Array.isArray(rawGroupAcls)) {
    throw new Error("group_acls 必须是数组");
  }
  const group_acls = rawGroupAcls.map((r, i) => normalizeGroupAclRule(r, i));

  const rawRevokedSubCas = doc.revoked_sub_cas ?? [];
  if (!Array.isArray(rawRevokedSubCas)) {
    throw new Error("revoked_sub_cas 必须是数组");
  }
  const revoked_sub_cas = Array.from(
    new Set(rawRevokedSubCas.map((s) => String(s ?? "").trim()).filter(Boolean))
  ).sort();

  // Exact top-level and nested field order matching Rust `policy.rs`
  const out = {
    network_id,
    epoch: doc.epoch,
    issued_at: doc.issued_at,
    nodes,
    revoked_nodes,
    exit_policy: {
      default_exit_node,
      per_node_exit,
      exit_mode,
    },
    dns_policy: {
      upstream_dns,
      follow_exit_dns,
    },
    subnet_routes,
    split_rules,
  };
  if (Object.keys(node_groups).length > 0) {
    out.node_groups = node_groups;
  }
  if (group_acls.length > 0) {
    out.group_acls = group_acls;
  }
  if (revoked_sub_cas.length > 0) {
    out.revoked_sub_cas = revoked_sub_cas;
  }
  return out;
}

export function validatePolicyDocument(doc) {
  canonicalizePolicyDocument(doc);
  return true;
}

export function canonicalPolicyJson(doc) {
  return JSON.stringify(canonicalizePolicyDocument(doc));
}

export function canonicalPolicyBytes(doc) {
  return textEncoder.encode(canonicalPolicyJson(doc));
}

export function buildPolicyDocument({
  network_id,
  epoch = 1,
  issued_at = nowUnixSeconds(),
  nodes = [],
  revoked_nodes = [],
  exit_policy = {},
  dns_policy = {},
  subnet_routes = [],
  split_rules = [],
  node_groups = {},
  group_acls = [],
  revoked_sub_cas = [],
} = {}) {
  return canonicalizePolicyDocument({
    network_id,
    epoch,
    issued_at,
    nodes,
    revoked_nodes,
    exit_policy,
    dns_policy,
    subnet_routes,
    split_rules,
    node_groups,
    group_acls,
    revoked_sub_cas,
  });
}

export function bumpEpoch(doc, { issuedAt = nowUnixSeconds() } = {}) {
  const current = canonicalizePolicyDocument(doc);
  return canonicalizePolicyDocument({
    ...current,
    epoch: current.epoch + 1,
    issued_at: issuedAt,
  });
}

export function setDefaultExit(doc, exitNodeId, exitMode = undefined) {
  const current = canonicalizePolicyDocument(doc);
  const nextDefault =
    exitNodeId === null || exitNodeId === undefined || exitNodeId === ""
      ? null
      : normalizeHex32(exitNodeId, "exitNodeId");
  const nextMode = exitMode === undefined ? current.exit_policy.exit_mode : exitMode;
  return canonicalizePolicyDocument({
    ...current,
    exit_policy: {
      ...current.exit_policy,
      default_exit_node: nextDefault,
      exit_mode: nextMode,
    },
  });
}

export function setPerNodeExit(doc, nodeId, exitNodeId) {
  const current = canonicalizePolicyDocument(doc);
  const key = normalizeHex32(nodeId, "nodeId");
  const nextMap = { ...current.exit_policy.per_node_exit };
  if (exitNodeId === null || exitNodeId === undefined || exitNodeId === "") {
    delete nextMap[key];
  } else {
    nextMap[key] = normalizeHex32(exitNodeId, "exitNodeId");
  }
  return canonicalizePolicyDocument({
    ...current,
    exit_policy: {
      ...current.exit_policy,
      per_node_exit: nextMap,
    },
  });
}

export function setDnsPolicy(doc, { upstream_dns, follow_exit_dns } = {}) {
  const current = canonicalizePolicyDocument(doc);
  return canonicalizePolicyDocument({
    ...current,
    dns_policy: {
      upstream_dns: upstream_dns === undefined ? current.dns_policy.upstream_dns : upstream_dns,
      follow_exit_dns: follow_exit_dns === undefined ? current.dns_policy.follow_exit_dns : Boolean(follow_exit_dns),
    },
  });
}

export function revokeNode(doc, nodeId) {
  const current = canonicalizePolicyDocument(doc);
  const target = normalizeHex32(nodeId, "nodeId");
  const revoked_nodes = Array.from(new Set([...current.revoked_nodes, target])).sort();
  const default_exit_node =
    current.exit_policy.default_exit_node === target ? null : current.exit_policy.default_exit_node;
  const per_node_exit = {};
  for (const [k, v] of Object.entries(current.exit_policy.per_node_exit)) {
    if (k !== target && v !== target) {
      per_node_exit[k] = v;
    }
  }
  return canonicalizePolicyDocument({
    ...current,
    revoked_nodes,
    exit_policy: {
      ...current.exit_policy,
      default_exit_node,
      per_node_exit,
    },
  });
}

export function authorizeNode(doc, nodeEntry) {
  const current = canonicalizePolicyDocument(doc);
  const normalized = normalizeNodeEntry(nodeEntry);
  const revoked_nodes = current.revoked_nodes.filter((id) => id !== normalized.node_id);
  const existingIdx = current.nodes.findIndex((n) => n.node_id === normalized.node_id);
  const nodes = current.nodes.slice();
  if (existingIdx >= 0) {
    nodes[existingIdx] = normalized;
  } else {
    nodes.push(normalized);
  }
  return canonicalizePolicyDocument({
    ...current,
    nodes,
    revoked_nodes,
  });
}

export function resolveExitFor(doc, nodeId) {
  const current = canonicalizePolicyDocument(doc);
  const key = normalizeHex32(nodeId, "nodeId");
  if (Object.prototype.hasOwnProperty.call(current.exit_policy.per_node_exit, key)) {
    return current.exit_policy.per_node_exit[key];
  }
  return current.exit_policy.default_exit_node;
}

export function addSubnetRoute(doc, rule) {
  const current = canonicalizePolicyDocument(doc);
  const normalized = normalizeSubnetRouteRule(rule, current.subnet_routes.length);
  const nextRoutes = current.subnet_routes.slice();
  const idx = nextRoutes.findIndex((r) => r.cidr === normalized.cidr);
  if (idx >= 0) {
    nextRoutes[idx] = normalized;
  } else {
    nextRoutes.push(normalized);
  }
  return canonicalizePolicyDocument({
    ...current,
    subnet_routes: nextRoutes,
  });
}

export function removeSubnetRoute(doc, cidrOrIndex) {
  const current = canonicalizePolicyDocument(doc);
  const nextRoutes =
    typeof cidrOrIndex === "number"
      ? current.subnet_routes.filter((_, i) => i !== cidrOrIndex)
      : current.subnet_routes.filter((r) => r.cidr !== String(cidrOrIndex).trim().toLowerCase());
  return canonicalizePolicyDocument({
    ...current,
    subnet_routes: nextRoutes,
  });
}

export function addSplitRule(doc, rule) {
  const current = canonicalizePolicyDocument(doc);
  const normalized = normalizeSplitRule(rule, current.split_rules.length);
  const nextRules = current.split_rules.slice();
  const idx = nextRules.findIndex(
    (r) => r.match_type === normalized.match_type && r.pattern === normalized.pattern
  );
  if (idx >= 0) {
    nextRules[idx] = normalized;
  } else {
    nextRules.push(normalized);
  }
  nextRules.sort((a, b) => a.priority - b.priority || a.pattern.localeCompare(b.pattern));
  return canonicalizePolicyDocument({
    ...current,
    split_rules: nextRules,
  });
}

export function removeSplitRule(doc, index) {
  const current = canonicalizePolicyDocument(doc);
  if (typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= current.split_rules.length) {
    throw new Error(`无效的分流规则索引: ${String(index)}`);
  }
  const nextRules = current.split_rules.filter((_, i) => i !== index);
  return canonicalizePolicyDocument({
    ...current,
    split_rules: nextRules,
  });
}

export function setNodeGroups(doc, nodeId, groups) {
  const current = canonicalizePolicyDocument(doc);
  const key = normalizeHex32(nodeId, "nodeId");
  const nextGroups = { ...(current.node_groups || {}) };
  const cleaned = normalizeGroupList(groups);
  if (cleaned.length > 0) {
    nextGroups[key] = cleaned;
  } else {
    delete nextGroups[key];
  }
  return canonicalizePolicyDocument({
    ...current,
    node_groups: nextGroups,
  });
}

export function addGroupAclRule(doc, rule) {
  const current = canonicalizePolicyDocument(doc);
  const prev = current.group_acls || [];
  const normalized = normalizeGroupAclRule(rule, prev.length);
  const nextAcls = prev.slice();
  const idx = nextAcls.findIndex((r) => r.name === normalized.name);
  if (idx >= 0) {
    nextAcls[idx] = normalized;
  } else {
    nextAcls.push(normalized);
  }
  nextAcls.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
  return canonicalizePolicyDocument({
    ...current,
    group_acls: nextAcls,
  });
}

export function removeGroupAclRule(doc, index) {
  const current = canonicalizePolicyDocument(doc);
  const prev = current.group_acls || [];
  if (typeof index !== "number" || !Number.isInteger(index) || index < 0 || index >= prev.length) {
    throw new Error(`无效的组 ACL 规则索引: ${String(index)}`);
  }
  const nextAcls = prev.filter((_, i) => i !== index);
  return canonicalizePolicyDocument({
    ...current,
    group_acls: nextAcls,
  });
}

export function addRevokedSubCa(doc, subCaId) {
  const current = canonicalizePolicyDocument(doc);
  const id = String(subCaId ?? "").trim();
  if (!id) {
    throw new Error("子 CA ID 不能为空");
  }
  const nextRevoked = Array.from(new Set([...(current.revoked_sub_cas || []), id])).sort();
  return canonicalizePolicyDocument({
    ...current,
    revoked_sub_cas: nextRevoked,
  });
}

export function removeRevokedSubCa(doc, subCaId) {
  const current = canonicalizePolicyDocument(doc);
  const id = String(subCaId ?? "").trim();
  const nextRevoked = (current.revoked_sub_cas || []).filter((s) => s !== id);
  return canonicalizePolicyDocument({
    ...current,
    revoked_sub_cas: nextRevoked,
  });
}

// ---------------------------------------------------------------------------
// WebCrypto Ed25519 Root Key helpers
// ---------------------------------------------------------------------------

export async function isEd25519Supported() {
  try {
    const subtle = getSubtle();
    const pair = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    return Boolean(pair?.publicKey && pair?.privateKey);
  } catch {
    return false;
  }
}

export async function assertEd25519Supported() {
  const ok = await isEd25519Supported();
  if (!ok) {
    throw new Error(
      "当前运行时 WebCrypto 不支持 Ed25519 算法。请升级到新版 Chrome/Edge/Firefox 或 Node.js >= 22，或使用离线 CLI 签名。"
    );
  }
}

export async function generateRootKeyPair({ extractable = true } = {}) {
  await assertEd25519Supported();
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey({ name: "Ed25519" }, extractable, ["sign", "verify"]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", keyPair.publicKey));
  let pkcs8Base64 = null;
  if (extractable) {
    const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", keyPair.privateKey));
    pkcs8Base64 = bytesToBase64(pkcs8);
  }
  return {
    publicKey: keyPair.publicKey,
    privateKey: keyPair.privateKey,
    publicKeyHex: bytesToHex(rawPub),
    pkcs8Base64,
  };
}

export async function importRootKeyPairFromPkcs8(pkcs8Base64, { extractable = false } = {}) {
  await assertEd25519Supported();
  const subtle = getSubtle();
  const pkcs8Bytes = base64ToBytes(pkcs8Base64.trim());
  const privateKey = await subtle.importKey("pkcs8", pkcs8Bytes, { name: "Ed25519" }, extractable, ["sign"]);
  // Derive public key via JWK export if extractable, otherwise caller must supply publicKeyHex
  if (!extractable) {
    throw new Error("导入 PKCS#8 时需要 extractable=true 以便导出对应公钥；或传入已知公钥。");
  }
  const jwk = await subtle.exportKey("jwk", privateKey);
  if (!jwk.x) {
    throw new Error("无法从导入的 Ed25519 私钥导出公钥坐标 (jwk.x)");
  }
  const pubJwk = { kty: "OKP", crv: "Ed25519", x: jwk.x, key_ops: ["verify"], ext: true };
  const publicKey = await subtle.importKey("jwk", pubJwk, { name: "Ed25519" }, true, ["verify"]);
  const rawPub = new Uint8Array(await subtle.exportKey("raw", publicKey));
  return {
    publicKey,
    privateKey,
    publicKeyHex: bytesToHex(rawPub),
    pkcs8Base64: pkcs8Base64.trim(),
  };
}

export async function importRootPublicKeyHex(pubKeyHex) {
  await assertEd25519Supported();
  const subtle = getSubtle();
  const raw = hexToBytes(normalizeHex32(pubKeyHex, "rootPublicKeyHex"));
  return subtle.importKey("raw", raw, { name: "Ed25519" }, true, ["verify"]);
}

export async function signBytes(privateKey, data) {
  const subtle = getSubtle();
  const payload = data instanceof Uint8Array ? data : new Uint8Array(data);
  const sig = await subtle.sign({ name: "Ed25519" }, privateKey, payload);
  return new Uint8Array(sig);
}

export async function verifyBytes(publicKey, signature, data) {
  const subtle = getSubtle();
  const sig = signature instanceof Uint8Array ? signature : new Uint8Array(signature);
  const payload = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (sig.length !== 64) {
    return false;
  }
  return subtle.verify({ name: "Ed25519" }, publicKey, sig, payload);
}

// ---------------------------------------------------------------------------
// Clean-room pure-JS BLAKE3-256 (zero dependencies, matches Rust `blake3::hash`)
// ---------------------------------------------------------------------------

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const BLAKE3_CHUNK_LEN = 1024;
const BLAKE3_BLOCK_LEN = 64;
const BLAKE3_FLAG_CHUNK_START = 1;
const BLAKE3_FLAG_CHUNK_END = 2;
const BLAKE3_FLAG_PARENT = 4;
const BLAKE3_FLAG_ROOT = 8;

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function blake3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) | 0;
  s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) | 0;
  s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0;
  s[b] = rotr32(s[b] ^ s[c], 7);
}

function blake3Compress(cv, blockWords, counter, blockLen, flags) {
  const s = new Uint32Array(16);
  s[0] = cv[0]; s[1] = cv[1]; s[2] = cv[2]; s[3] = cv[3];
  s[4] = cv[4]; s[5] = cv[5]; s[6] = cv[6]; s[7] = cv[7];
  s[8] = BLAKE3_IV[0]; s[9] = BLAKE3_IV[1]; s[10] = BLAKE3_IV[2]; s[11] = BLAKE3_IV[3];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let m = new Uint32Array(blockWords);
  for (let round = 0; round < 7; round += 1) {
    // Columns
    blake3G(s, 0, 4, 8, 12, m[0], m[1]);
    blake3G(s, 1, 5, 9, 13, m[2], m[3]);
    blake3G(s, 2, 6, 10, 14, m[4], m[5]);
    blake3G(s, 3, 7, 11, 15, m[6], m[7]);
    // Diagonals
    blake3G(s, 0, 5, 10, 15, m[8], m[9]);
    blake3G(s, 1, 6, 11, 12, m[10], m[11]);
    blake3G(s, 2, 7, 8, 13, m[12], m[13]);
    blake3G(s, 3, 4, 9, 14, m[14], m[15]);
    if (round < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) {
        next[i] = m[BLAKE3_MSG_PERM[i]];
      }
      m = next;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    s[i] ^= s[i + 8];
    s[i + 8] ^= cv[i];
  }
  return s;
}

function readLeWords16(bytes, offset, length) {
  const words = new Uint32Array(16);
  const block = new Uint8Array(BLAKE3_BLOCK_LEN);
  if (length > 0) {
    block.set(bytes.subarray(offset, offset + length), 0);
  }
  const view = new DataView(block.buffer);
  for (let i = 0; i < 16; i += 1) {
    words[i] = view.getUint32(i * 4, true);
  }
  return words;
}

function blake3WordsToBytes(words) {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) {
    view.setUint32(i * 4, words[i], true);
  }
  return out;
}

function blake3ParentOutput(leftCv, rightCv, flags) {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return {
    inputCv: BLAKE3_IV,
    blockWords,
    counter: 0,
    blockLen: BLAKE3_BLOCK_LEN,
    flags: flags | BLAKE3_FLAG_PARENT,
  };
}

function blake3CompressChunkOutput(chunkBytes, chunkCounter) {
  let cv = new Uint32Array(BLAKE3_IV);
  const len = chunkBytes.length;
  const numBlocks = Math.max(1, Math.ceil(len / BLAKE3_BLOCK_LEN));
  for (let b = 0; b < numBlocks - 1; b += 1) {
    const words = readLeWords16(chunkBytes, b * BLAKE3_BLOCK_LEN, BLAKE3_BLOCK_LEN);
    const flags = b === 0 ? BLAKE3_FLAG_CHUNK_START : 0;
    const out = blake3Compress(cv, words, chunkCounter, BLAKE3_BLOCK_LEN, flags);
    cv = out.subarray(0, 8);
  }
  const lastIdx = numBlocks - 1;
  const lastOffset = lastIdx * BLAKE3_BLOCK_LEN;
  const lastLen = len - lastOffset;
  const lastWords = readLeWords16(chunkBytes, lastOffset, lastLen);
  const lastFlags = (lastIdx === 0 ? BLAKE3_FLAG_CHUNK_START : 0) | BLAKE3_FLAG_CHUNK_END;
  return {
    inputCv: cv,
    blockWords: lastWords,
    counter: chunkCounter,
    blockLen: lastLen,
    flags: lastFlags,
  };
}

export function blake3(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const cvStack = [];
  let offset = 0;
  let chunkCounter = 0;

  while (bytes.length - offset > BLAKE3_CHUNK_LEN) {
    const chunk = bytes.subarray(offset, offset + BLAKE3_CHUNK_LEN);
    const output = blake3CompressChunkOutput(chunk, chunkCounter);
    let newCv = blake3Compress(
      output.inputCv,
      output.blockWords,
      output.counter,
      output.blockLen,
      output.flags
    ).subarray(0, 8);

    chunkCounter += 1;
    let totalChunks = chunkCounter;
    while ((totalChunks & 1) === 0) {
      const parent = blake3ParentOutput(cvStack.pop(), newCv, 0);
      newCv = blake3Compress(
        parent.inputCv,
        parent.blockWords,
        parent.counter,
        parent.blockLen,
        parent.flags
      ).subarray(0, 8);
      totalChunks >>>= 1;
    }
    cvStack.push(newCv);
    offset += BLAKE3_CHUNK_LEN;
  }

  let output = blake3CompressChunkOutput(bytes.subarray(offset), chunkCounter);
  while (cvStack.length > 0) {
    const cv = blake3Compress(
      output.inputCv,
      output.blockWords,
      output.counter,
      output.blockLen,
      output.flags
    ).subarray(0, 8);
    output = blake3ParentOutput(cvStack.pop(), cv, 0);
  }

  const root = blake3Compress(
    output.inputCv,
    output.blockWords,
    output.counter,
    output.blockLen,
    output.flags | BLAKE3_FLAG_ROOT
  );
  return blake3WordsToBytes(root);
}

/**
 * Compute domain-separated signing digest over canonical PolicyDocument bytes.
 * Defaults to clean-room BLAKE3-256 over `POLICY_DOMAIN || canonicalBytes`
 * for exact wire-protocol parity with Rust `core-identity::PolicyDocument::signing_digest`.
 */
export async function computePolicySigningDigest(doc, { digestFn = null } = {}) {
  const domainBytes = textEncoder.encode(POLICY_DOMAIN);
  const bodyBytes = canonicalPolicyBytes(doc);
  const input = new Uint8Array(domainBytes.length + bodyBytes.length);
  input.set(domainBytes, 0);
  input.set(bodyBytes, domainBytes.length);

  if (typeof digestFn === "function") {
    const out = await digestFn(input);
    return out instanceof Uint8Array ? out : new Uint8Array(out);
  }
  return blake3(input);
}

export async function signPolicyDocument(rootKeyPair, doc, { digestFn = null } = {}) {
  if (!rootKeyPair?.privateKey) {
    throw new Error("缺少有效的 Ed25519 Root 私钥");
  }
  const document = canonicalizePolicyDocument(doc);
  const digest = await computePolicySigningDigest(document, { digestFn });
  const sigBytes = await signBytes(rootKeyPair.privateKey, digest);
  return {
    document,
    signature: bytesToHex(sigBytes),
  };
}

export async function verifySignedPolicyDocument(
  rootPublicKey,
  signedDoc,
  { minEpochExclusive = 0, expectedNetworkId = null, digestFn = null } = {}
) {
  if (!signedDoc || typeof signedDoc !== "object") {
    throw new Error("SignedPolicyDocument 必须是对象");
  }
  const document = canonicalizePolicyDocument(signedDoc.document);
  const sigHex = normalizeHex64(signedDoc.signature, "signature");

  if (expectedNetworkId !== null && expectedNetworkId !== undefined) {
    const expected = normalizeHex32(expectedNetworkId, "expectedNetworkId");
    if (document.network_id !== expected) {
      throw new Error(`network_id 不匹配: 期望 ${expected}, 实际 ${document.network_id}`);
    }
  }
  if (document.epoch <= minEpochExclusive) {
    throw new Error(`检测到策略回滚 (StaleEpoch): epoch=${document.epoch} <= min=${minEpochExclusive}`);
  }

  const pubKey =
    typeof rootPublicKey === "string" ? await importRootPublicKeyHex(rootPublicKey) : rootPublicKey;
  const digest = await computePolicySigningDigest(document, { digestFn });
  const ok = await verifyBytes(pubKey, hexToBytes(sigHex), digest);
  if (!ok) {
    throw new Error("Ed25519 策略签名验证失败");
  }
  return true;
}

// ---------------------------------------------------------------------------
// WebCrypto AES-256-GCM E2EE Policy Snapshot helpers (Zero-Knowledge mailbox)
// ---------------------------------------------------------------------------

export async function generateSnapshotKey() {
  const subtle = getSubtle();
  return subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function deriveSnapshotKey(passphrase, saltBytes, iterations = 100000) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("加密口令不能为空");
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    textEncoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function resolveAesKey(keyOrPassphrase, existingSalt = null, iterations = 100000) {
  if (typeof keyOrPassphrase === "string") {
    const salt = existingSalt ?? globalThis.crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveSnapshotKey(keyOrPassphrase, salt, iterations);
    return { key, kdf: "PBKDF2-SHA256", salt, iterations };
  }
  if (keyOrPassphrase && typeof keyOrPassphrase === "object" && keyOrPassphrase.type === "secret") {
    return { key: keyOrPassphrase, kdf: "raw", salt: null, iterations: 0 };
  }
  throw new Error("请提供非空口令字符串或有效的 AES-256-GCM CryptoKey");
}

export async function encryptPolicySnapshot(payload, keyOrPassphrase, { aad = "veilmesh-snapshot-v1" } = {}) {
  const subtle = getSubtle();
  const { key, kdf, salt, iterations } = await resolveAesKey(keyOrPassphrase);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const additionalData = textEncoder.encode(aad);

  const ciphertextBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData,
      tagLength: 128,
    },
    key,
    plaintext
  );

  return {
    version: 1,
    alg: "AES-256-GCM",
    kdf,
    iterations,
    salt: salt ? bytesToBase64(salt) : null,
    iv: bytesToBase64(iv),
    aad,
    ciphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
  };
}

export async function decryptPolicySnapshot(envelope, keyOrPassphrase) {
  if (!envelope || typeof envelope !== "object" || envelope.alg !== "AES-256-GCM") {
    throw new Error("无效的 E2EE 快照信封（仅支持 AES-256-GCM）");
  }
  const subtle = getSubtle();
  const saltBytes = envelope.salt ? base64ToBytes(envelope.salt) : null;
  if (typeof keyOrPassphrase === "string" && envelope.kdf !== "PBKDF2-SHA256") {
    throw new Error("该快照未使用口令 KDF 加密，请传入对应的 CryptoKey");
  }
  const { key } = await resolveAesKey(
    keyOrPassphrase,
    saltBytes,
    envelope.iterations || 100000
  );
  const iv = base64ToBytes(envelope.iv);
  const additionalData = textEncoder.encode(envelope.aad ?? "veilmesh-snapshot-v1");
  const ciphertext = base64ToBytes(envelope.ciphertext);

  let plaintextBuf;
  try {
    plaintextBuf = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData,
        tagLength: 128,
      },
      key,
      ciphertext
    );
  } catch {
    throw new Error("快照解密或完整性校验失败（口令/密钥错误或数据被篡改）");
  }

  return JSON.parse(textDecoder.decode(new Uint8Array(plaintextBuf)));
}

// ---------------------------------------------------------------------------
// 30-second Invite URI helpers (byte-for-byte parity with core-identity::invite)
// ---------------------------------------------------------------------------

export function normalizeHex8(value, fieldName = "short_id") {
  if (typeof value !== "string" || !HEX8_RE.test(value)) {
    throw new Error(`${fieldName} 必须是 16 位十六进制字符串 (8 字节)`);
  }
  return value.toLowerCase();
}

export function deriveNetworkIdFromRootPubHex(rootPubHex) {
  const pubBytes = hexToBytes(normalizeHex32(rootPubHex, "root_pubkey"));
  const domainBytes = textEncoder.encode(NETWORK_ID_DOMAIN);
  const input = new Uint8Array(domainBytes.length + pubBytes.length);
  input.set(domainBytes, 0);
  input.set(pubBytes, domainBytes.length);
  return bytesToHex(blake3(input));
}

export function rfc3986Encode(input) {
  const bytes = textEncoder.encode(String(input));
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x5f || // _
      b === 0x2e || // .
      b === 0x7e;   // ~
    if (isUnreserved) {
      out += String.fromCharCode(b);
    } else {
      out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

export function rfc3986Decode(input) {
  if (typeof input !== "string") {
    throw new Error("无效的 percent-encoded 参数");
  }
  const out = [];
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === "%") {
      if (i + 2 >= input.length) {
        throw new Error("邀请链接中存在截断的 percent-encoding");
      }
      const hexPair = input.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hexPair)) {
        throw new Error("邀请链接中存在无效的 percent-encoding 转义");
      }
      out.push(parseInt(hexPair, 16));
      i += 2;
    } else {
      const code = input.charCodeAt(i);
      if (code > 0x7f) {
        throw new Error("邀请链接参数包含未编码的非 ASCII 字符");
      }
      out.push(code);
    }
  }
  return textDecoder.decode(new Uint8Array(out));
}

function validateSni(value, fieldName = "sni") {
  if (typeof value !== "string" || value.length === 0 || /[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new Error(`${fieldName} 必须是非空且不含空白/控制字符的域名`);
  }
  return value;
}

function normalizeInviteFields(invite) {
  if (!invite || typeof invite !== "object") {
    throw new Error("InviteUri 必须是对象");
  }
  const network_id = normalizeHex32(invite.network_id, "network_id");
  const root_pubkey = normalizeHex32(invite.root_pubkey, "root_pubkey");
  if (typeof invite.rendezvous_addr !== "string" || invite.rendezvous_addr.trim().length === 0) {
    throw new Error("rendezvous_addr 不能为空");
  }
  const short_id = normalizeHex8(invite.short_id, "short_id");
  assertNonNegativeSafeInt(invite.expiry_sec, "expiry_sec");
  const network_name =
    invite.network_name === null || invite.network_name === undefined || String(invite.network_name).length === 0
      ? null
      : String(invite.network_name);
  const server_pubkey =
    invite.server_pubkey === null || invite.server_pubkey === undefined || invite.server_pubkey === ""
      ? null
      : normalizeHex32(invite.server_pubkey, "server_pubkey");
  const sni =
    invite.sni === null || invite.sni === undefined || invite.sni === ""
      ? null
      : validateSni(String(invite.sni), "sni");
  const network_key =
    invite.network_key === null || invite.network_key === undefined || invite.network_key === ""
      ? null
      : normalizeHex32(invite.network_key, "network_key");
  return {
    network_id,
    root_pubkey,
    rendezvous_addr: invite.rendezvous_addr,
    short_id,
    expiry_sec: invite.expiry_sec,
    network_name,
    server_pubkey,
    sni,
    network_key,
  };
}

export function computeInviteSigningDigest(invite) {
  const f = normalizeInviteFields(invite);
  let canonical = [
    f.network_id,
    f.root_pubkey,
    rfc3986Encode(f.rendezvous_addr),
    f.short_id,
    String(f.expiry_sec),
    f.network_name ? rfc3986Encode(f.network_name) : "",
  ].join("\n");
  if (f.server_pubkey !== null || f.sni !== null || f.network_key !== null) {
    if (f.server_pubkey !== null) {
      canonical += `\nspk=${f.server_pubkey}`;
    }
    if (f.sni !== null) {
      canonical += `\nsni=${rfc3986Encode(f.sni)}`;
    }
    if (f.network_key !== null) {
      canonical += `\nnk=${f.network_key}`;
    }
  }
  const domainBytes = textEncoder.encode(INVITE_DOMAIN);
  const bodyBytes = textEncoder.encode(canonical);
  const input = new Uint8Array(domainBytes.length + bodyBytes.length);
  input.set(domainBytes, 0);
  input.set(bodyBytes, domainBytes.length);
  return blake3(input);
}

export async function signInvite(
  rootKeyPair,
  {
    rendezvous_addr,
    short_id = null,
    expiry_sec = 0,
    network_name = null,
    server_pubkey = null,
    sni = null,
    network_key = null,
  } = {}
) {
  if (!rootKeyPair?.privateKey || !rootKeyPair?.publicKeyHex) {
    throw new Error("请先在浏览器内存中生成或导入 Ed25519 Root 密钥");
  }
  const root_pubkey = normalizeHex32(rootKeyPair.publicKeyHex, "root_pubkey");
  const network_id = deriveNetworkIdFromRootPubHex(root_pubkey);
  const resolvedShortId =
    short_id === null || short_id === undefined || short_id === ""
      ? bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))
      : normalizeHex8(short_id, "short_id");
  const fields = normalizeInviteFields({
    network_id,
    root_pubkey,
    rendezvous_addr,
    short_id: resolvedShortId,
    expiry_sec,
    network_name,
    server_pubkey,
    sni,
    network_key,
  });
  const digest = computeInviteSigningDigest(fields);
  const sigBytes = await signBytes(rootKeyPair.privateKey, digest);
  return {
    ...fields,
    signature: bytesToHex(sigBytes),
  };
}

export function encodeInviteUri(invite) {
  const f = normalizeInviteFields(invite);
  const signature = normalizeHex64(invite.signature, "signature");
  let uri =
    `${INVITE_URI_PREFIX}net=${f.network_id}` +
    `&rk=${f.root_pubkey}` +
    `&rdv=${rfc3986Encode(f.rendezvous_addr)}` +
    `&sid=${f.short_id}` +
    `&exp=${f.expiry_sec}`;
  if (f.network_name) {
    uri += `&name=${rfc3986Encode(f.network_name)}`;
  }
  if (f.server_pubkey) {
    uri += `&spk=${f.server_pubkey}`;
  }
  if (f.sni) {
    uri += `&sni=${rfc3986Encode(f.sni)}`;
  }
  if (f.network_key) {
    uri += `&nk=${f.network_key}`;
  }
  uri += `&sig=${signature}`;
  return uri;
}

export function parseInviteUri(uriString) {
  if (typeof uriString !== "string") {
    throw new Error("邀请链接必须是字符串");
  }
  const trimmed = uriString.trim();
  if (!trimmed.startsWith(INVITE_URI_PREFIX)) {
    throw new Error("邀请链接必须以 veilmesh://join? 开头");
  }
  const query = trimmed.slice(INVITE_URI_PREFIX.length);
  if (!query) {
    throw new Error("邀请链接缺少查询参数");
  }
  const allowed = new Set(["net", "rk", "rdv", "sid", "exp", "name", "spk", "sni", "nk", "sig"]);
  const params = {};
  for (const pair of query.split("&")) {
    if (!pair) {
      throw new Error("邀请链接包含空查询参数");
    }
    const eqIdx = pair.indexOf("=");
    if (eqIdx === -1) {
      throw new Error(`邀请链接参数缺少 '=': ${pair}`);
    }
    const key = pair.slice(0, eqIdx);
    const val = pair.slice(eqIdx + 1);
    if (!allowed.has(key)) {
      throw new Error(`邀请链接包含未知参数: ${key}`);
    }
    if (Object.prototype.hasOwnProperty.call(params, key)) {
      throw new Error(`邀请链接包含重复参数: ${key}`);
    }
    params[key] = val;
  }
  for (const req of ["net", "rk", "rdv", "sid", "exp", "sig"]) {
    if (!Object.prototype.hasOwnProperty.call(params, req)) {
      throw new Error(`邀请链接缺少必需参数: ${req}`);
    }
  }
  if (!/^\d+$/.test(params.exp)) {
    throw new Error("邀请链接参数 exp 必须是非负整数");
  }
  const expiry_sec = Number(params.exp);
  if (!Number.isSafeInteger(expiry_sec)) {
    throw new Error("邀请链接参数 exp 超出安全整数范围");
  }
  const rendezvous_addr = rfc3986Decode(params.rdv);
  if (!rendezvous_addr.trim()) {
    throw new Error("邀请链接参数 rdv 不能为空");
  }
  const rawName = params.name !== undefined ? rfc3986Decode(params.name) : "";
  const network_name = rawName.length > 0 ? rawName : null;
  const server_pubkey = params.spk !== undefined ? normalizeHex32(params.spk, "spk") : null;
  const sni = params.sni !== undefined ? validateSni(rfc3986Decode(params.sni), "sni") : null;
  const network_key = params.nk !== undefined ? normalizeHex32(params.nk, "nk") : null;

  return {
    network_id: normalizeHex32(params.net, "net"),
    root_pubkey: normalizeHex32(params.rk, "rk"),
    rendezvous_addr,
    short_id: normalizeHex8(params.sid, "sid"),
    expiry_sec,
    network_name,
    server_pubkey,
    sni,
    network_key,
    signature: normalizeHex64(params.sig, "sig"),
  };
}

export async function verifyInvite(invite, nowSec = nowUnixSeconds()) {
  const f = normalizeInviteFields(invite);
  const signature = normalizeHex64(invite.signature, "signature");
  const expectedNet = deriveNetworkIdFromRootPubHex(f.root_pubkey);
  if (f.network_id !== expectedNet) {
    throw new Error("NetworkMismatch：network_id 与 root_pubkey 派生值不匹配");
  }
  if (f.expiry_sec !== 0 && nowSec > f.expiry_sec) {
    throw new Error(`InviteExpired：邀请链接已过期（expiry=${f.expiry_sec}, now=${nowSec}）`);
  }
  const pubKey = await importRootPublicKeyHex(f.root_pubkey);
  const digest = computeInviteSigningDigest(f);
  const ok = await verifyBytes(pubKey, hexToBytes(signature), digest);
  if (!ok) {
    throw new Error("InvalidSignature：Ed25519 邀请签名验证失败（内容可能已被篡改）");
  }
  return true;
}
