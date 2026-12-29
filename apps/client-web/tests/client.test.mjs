import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyClientExit,
  buildClientExitPayload,
  buildExitOptions,
  createDemoClientStatus,
  decodeShortInviteCode,
  encodeShortInviteCode,
  formatBytes,
  formatInvitePreview,
  formatPathDiagnosticVerdict,
  mapPathTierLabel,
  normalizeClientStatus,
  resolveJoinInput,
  validateJoinUri,
} from "../client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_ROOT = path.resolve(__dirname, "..");

const VALID_NET = "0123456789abcdef".repeat(4);
const VALID_RK = "fedcba9876543210".repeat(4);
const VALID_SID = "0102030405060708";
const VALID_SIG = "aa".repeat(64);

test("validateJoinUri accepts valid veilmesh://join URI and extracts fields", () => {
  const uri = `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=rdv.example.com%3A8443&sid=${VALID_SID}&exp=1893456000&name=%E5%AE%B6%E5%BA%AD%E7%BB%84%E7%BD%91&sig=${VALID_SIG}`;
  const parsed = validateJoinUri(uri);
  assert.equal(parsed.network_id, VALID_NET);
  assert.equal(parsed.root_pubkey, VALID_RK);
  assert.equal(parsed.rendezvous_addr, "rdv.example.com:8443");
  assert.equal(parsed.short_id, VALID_SID);
  assert.equal(parsed.expiry_sec, 1893456000);
  assert.equal(parsed.network_name, "家庭组网");
});

test("validateJoinUri rejects malformed scheme, missing params, bad hex, and unknown params", () => {
  assert.throws(() => validateJoinUri("https://example.com"), /veilmesh:\/\/join\?/);
  assert.throws(() => validateJoinUri("veilmesh://join?"), /缺少查询参数/);
  assert.throws(() => validateJoinUri(`veilmesh://join?net=${VALID_NET}`), /缺少必需参数/);
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=abc&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&sig=${VALID_SIG}`
      ),
    /net/
  );
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=bad&exp=0&sig=${VALID_SIG}`
      ),
    /sid/
  );
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&sig=${VALID_SIG}&extra=1`
      ),
    /未知参数/
  );
});

test("validateJoinUri accepts optional spk/sni/nk parameters and rejects malformed ones", () => {
  const spk = "42".repeat(32);
  const nk = "99".repeat(32);
  const uri = `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=rdv.example.com%3A443&sid=${VALID_SID}&exp=0&spk=${spk.toUpperCase()}&sni=www.microsoft.com&nk=${nk.toUpperCase()}&sig=${VALID_SIG}`;
  const parsed = validateJoinUri(uri);
  assert.equal(parsed.server_pubkey, spk);
  assert.equal(parsed.sni, "www.microsoft.com");
  assert.equal(parsed.network_key, nk);

  const v1 = validateJoinUri(
    `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=rdv.example.com%3A443&sid=${VALID_SID}&exp=0&sig=${VALID_SIG}`
  );
  assert.equal(v1.server_pubkey, null);
  assert.equal(v1.sni, null);
  assert.equal(v1.network_key, null);

  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&spk=bad&sig=${VALID_SIG}`
      ),
    /spk/
  );
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&nk=bad&sig=${VALID_SIG}`
      ),
    /nk/
  );
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&sni=&sig=${VALID_SIG}`
      ),
    /sni/
  );
  assert.throws(
    () =>
      validateJoinUri(
        `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4:443&sid=${VALID_SID}&exp=0&sni=bad%20host&sig=${VALID_SIG}`
      ),
    /sni/
  );
});

test("normalizeClientStatus distinguishes P2P direct vs domestic relay and preserves tun_mode/tun_active", () => {
  const p2p = normalizeClientStatus({
    virtual_ipv4: "100.64.0.10",
    virtual_ipv6: "fd01::10",
    tun_mode: "auto",
    tun_active: true,
    rtt_ms: 9,
    relay_hops: 0,
    tx_bytes: 2048,
    rx_bytes: 4096,
    peers: [{ node_id: "aa".repeat(32), online: true, rtt_ms: 9, relay_hops: 0 }],
  });
  assert.equal(p2p.linkType, "p2p");
  assert.equal(p2p.linkLabel, "P2P 直连");
  assert.equal(p2p.tun_mode, "auto");
  assert.equal(p2p.tun_active, true);
  assert.equal(p2p.ipv4, "100.64.0.10");

  const relay = normalizeClientStatus({
    tun_mode: "mock",
    tun_active: false,
    peers: [{ node_id: "bb".repeat(32), online: true, rtt_ms: 58, relay_hops: 2 }],
  });
  assert.equal(relay.linkType, "relay");
  assert.equal(relay.linkLabel, "国内中继 (2 跳)");
  assert.equal(relay.tun_mode, "mock");
  assert.equal(relay.tun_active, false);

  const demo = createDemoClientStatus();
  assert.equal(demo.linkType, "p2p");
});

test("formatBytes and buildExitOptions produce expected user-facing values", () => {
  assert.equal(formatBytes(null), "—");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KiB");
  assert.equal(formatBytes(2 * 1024 * 1024), "2.00 MiB");

  const opts = buildExitOptions(
    [
      { node_id: "aa".repeat(32), name: "openwrt-home" },
      { node_id: "bb".repeat(32), name: "nas-exit" },
    ],
    "aa".repeat(32)
  );
  assert.equal(opts[0].value, "direct");
  assert.equal(opts[1].value, "openwrt_home");
  assert.equal(opts[2].label, "openwrt-home [全局默认]");
  assert.equal(opts[3].label, "nas-exit");
});

test("formatInvitePreview renders plain-Chinese summary with nk, sni, and expiry states", () => {
  const spk = "42".repeat(32);
  const nk = "99".repeat(32);
  const futureExp = 1900000000;
  const parsed = validateJoinUri(
    `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=vps.example.com%3A8443&sid=${VALID_SID}&exp=${futureExp}&name=%E6%88%91%E5%AE%B6%E5%86%85%E7%BD%91&spk=${spk}&sni=www.microsoft.com&nk=${nk}&sig=${VALID_SIG}`
  );
  const preview = formatInvitePreview(parsed, futureExp - 3600);
  assert.equal(preview.networkName, "我家内网");
  assert.equal(preview.rendezvousAddr, "vps.example.com:8443");
  assert.equal(preview.disguiseDomain, "www.microsoft.com");
  assert.equal(preview.hasZeroKnowledgeKey, true);
  assert.ok(preview.zeroKnowledgeLabel.includes("真零知识"));
  assert.equal(preview.hasServerPubkey, true);
  assert.equal(preview.isExpired, false);
  assert.ok(preview.expiryLabel.includes("前有效"));
  assert.ok(preview.summaryText.includes("我家内网"));
  assert.ok(preview.summaryText.includes("www.microsoft.com"));

  const expiredPreview = formatInvitePreview(parsed, futureExp + 10);
  assert.equal(expiredPreview.isExpired, true);
  assert.ok(expiredPreview.expiryLabel.includes("已过期"));

  const minimal = validateJoinUri(
    `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=1.2.3.4%3A443&sid=${VALID_SID}&exp=0&sig=${VALID_SIG}`
  );
  const minPreview = formatInvitePreview(minimal, 1700000000);
  assert.ok(minPreview.networkName.includes("未命名网络"));
  assert.equal(minPreview.hasZeroKnowledgeKey, false);
  assert.equal(minPreview.expiryLabel, "永不过期");
  assert.equal(minPreview.isExpired, false);
});

test("buildClientExitPayload and applyClientExit send real POST /api/client/exit payloads", async () => {
  const openwrtId = "aa".repeat(32);
  const nasId = "bb".repeat(32);
  const peers = [
    { node_id: openwrtId, name: "openwrt-home", roles: ["exit_node"], online: true },
    { node_id: nasId, name: "nas-exit", roles: ["client"], online: true },
  ];

  // Direct mode clears exit node and disables system exit routes
  assert.deepEqual(buildClientExitPayload("direct", { defaultExitNodeId: openwrtId, peers, applySystemRoutes: true }), {
    exit_node_id: null,
    apply_system_routes: false,
  });

  // openwrt_home resolves to actual 64-hex node_id
  assert.deepEqual(
    buildClientExitPayload("openwrt_home", { defaultExitNodeId: null, peers, applySystemRoutes: true }),
    {
      exit_node_id: openwrtId,
      apply_system_routes: true,
    }
  );

  // Explicit node_id preserves apply_system_routes flag
  const calls = [];
  const fakeFetch = async (url, options) => {
    calls.push({ url, method: options.method, body: JSON.parse(options.body) });
    return { ok: true, routes_applied: true, competing_tun_detected: false, message: "出口路由已生效" };
  };

  const res = await applyClientExit(fakeFetch, nasId.toUpperCase(), {
    peers,
    applySystemRoutes: true,
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/api/client/exit");
  assert.equal(calls[0].method, "POST");
  assert.deepEqual(calls[0].body, { exit_node_id: nasId, apply_system_routes: true });
  assert.equal(res.response.routes_applied, true);

  // Direct reset via applyClientExit
  await applyClientExit(fakeFetch, "direct", { peers, applySystemRoutes: true });
  assert.deepEqual(calls[1].body, { exit_node_id: null, apply_system_routes: false });

  // Invalid / unavailable exit throws descriptive Chinese error
  assert.throws(() => buildClientExitPayload("openwrt_home", { peers: [] }), /暂未发现可用/);
  assert.throws(() => buildClientExitPayload("not-a-hex-id", { peers }), /64 位十六进制/);
});

test("normalizeClientStatus maps path tiers, egress mode, and competing TUN warning", () => {
  assert.equal(mapPathTierLabel("LanPhysical", 0), "局域网直连");
  assert.equal(mapPathTierLabel("DirectPublicIpv4", 0), "公网直连");
  assert.equal(mapPathTierLabel("OverlayCgnat", 0), "覆盖网");
  assert.equal(mapPathTierLabel("LanPhysical", 1), "国内中继");

  const st = normalizeClientStatus({
    virtual_ipv4: "10.196.0.12",
    virtual_ipv6: "fd01::12",
    tun_mode: "auto",
    tun_active: true,
    default_exit_node: "aa".repeat(32),
    exit_routes_active: true,
    rendezvous_connected: true,
    competing_tun_detected: true,
    competing_tun_routes: ["0.0.0.0/3 via 198.18.0.2", "198.18.0.0/15"],
    coexistence_mode: "exit_conflict",
    competing_tun_hint: "Clash Verge FakeIP TUN (198.18.0.1) 正在运行",
    active_peer_endpoints: [
      { node_id: "aa".repeat(32), endpoint: "192.168.2.1:51820", path_tier: "LanPhysical", fitness_score: 990, rtt_ms: 5 },
    ],
    peers: [{ node_id: "aa".repeat(32), name: "openwrt-home", online: true, rtt_ms: 5, hops: 0 }],
  });
  assert.equal(st.pathTierLabel, "局域网直连");
  assert.equal(st.egressMode, "exit");
  assert.ok(st.egressModeLabel.includes("全流量走指定出口"));
  assert.ok(st.egressModeLabel.includes("openwrt-home"));
  assert.equal(st.competingTunDetected, true);
  assert.deepEqual(st.competingTunRoutes, ["0.0.0.0/3 via 198.18.0.2", "198.18.0.0/15"]);
  assert.equal(st.coexistenceMode, "exit_conflict");
  assert.ok(st.coexistenceLabel.includes("冲突"));
  assert.equal(st.competingTunHint, "Clash Verge FakeIP TUN (198.18.0.1) 正在运行");
  assert.equal(st.rendezvousConnected, true);

  // Backward-compatibility fallback when server omits coexistence_mode (mesh-only coexist).
  const meshCoexist = normalizeClientStatus({
    tun_mode: "auto",
    tun_active: true,
    default_exit_node: null,
    exit_routes_active: false,
    competing_tun_detected: true,
  });
  assert.equal(meshCoexist.coexistenceMode, "mesh_coexist_ok");
  assert.ok(meshCoexist.coexistenceLabel.includes("和平共存"));
  assert.ok(meshCoexist.coexistenceAdvice.includes("无需关闭原有代理"));
});

test("static client-web assets expose required UI sections and API hooks", () => {
  const html = fs.readFileSync(path.join(CLIENT_ROOT, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(CLIENT_ROOT, "styles.css"), "utf8");
  const js = fs.readFileSync(path.join(CLIENT_ROOT, "client.mjs"), "utf8");

  assert.ok(html.includes("一键入网"));
  assert.ok(html.includes("连接状态"));
  assert.ok(html.includes("出口节点切换"));
  assert.ok(html.includes("OpenWrt x86 &amp; VPS 已实网验证 · 移动端待实测"));
  assert.ok(html.includes('id="invitePreviewCard"'));
  assert.ok(html.includes('id="competingTunBanner"'));
  assert.ok(html.includes('id="valPathTier"'));
  assert.ok(html.includes('id="valEgressMode"'));
  assert.ok(html.includes('id="valCoexistence"'));
  assert.ok(html.includes('id="chkApplySystemRoutes"'));
  assert.ok(css.includes(".client-shell"));
  assert.ok(css.includes(".preview-card"));
  assert.ok(css.includes(".coexist-routes"));
  assert.ok(js.includes("/api/client/join"));
  assert.ok(js.includes("/api/client/exit"));
  assert.ok(js.includes("formatInvitePreview"));
  assert.ok(js.includes("btnSwitchMeshCoexist"));
  assert.ok(js.includes("window.confirm"));
  assert.ok(js.includes("/api/health"));
  assert.ok(js.includes("/api/status"));
  assert.ok(!js.includes("localStorage"));
  assert.ok(html.includes('id="pathVerdictBox"'));
  assert.ok(html.includes('id="diagPillsRow"'));
  assert.ok(html.includes("VM1-"));
  assert.ok(js.includes("resolveJoinInput"));
  assert.ok(js.includes("formatPathDiagnosticVerdict"));
});

test("VM1 short invite code round-trip, tamper rejection, and resolveJoinInput", () => {
  const uri = `veilmesh://join?net=${VALID_NET}&rk=${VALID_RK}&rdv=rdv.example.com%3A8443&sid=${VALID_SID}&exp=1893456000&name=%E5%AE%B6%E5%BA%AD%E7%BB%84%E7%BD%91&sig=${VALID_SIG}`;
  const shortCode = encodeShortInviteCode(uri);
  assert.ok(shortCode.startsWith("VM1-"));
  assert.equal(decodeShortInviteCode(shortCode), uri);

  const fromShort = resolveJoinInput(shortCode);
  assert.equal(fromShort.fromShortCode, true);
  assert.equal(fromShort.uri, uri);
  assert.equal(fromShort.network_name, "家庭组网");

  const fromUri = resolveJoinInput(uri);
  assert.equal(fromUri.fromShortCode, false);
  assert.equal(fromUri.uri, uri);

  const tampered = shortCode.slice(0, -1) + (shortCode.endsWith("0") ? "1" : "0");
  assert.throws(() => decodeShortInviteCode(tampered), /校验失败|篡改/);
});

test("formatPathDiagnosticVerdict handles LAN, public, no peer, and optional obf_genome/udp_hop fields", () => {
  const lan = formatPathDiagnosticVerdict({
    rtt_ms: 4,
    relay_hops: 0,
    active_peer_endpoints: [{ path_tier: "LanPhysical", rtt_ms: 4 }],
    peers: [{ node_id: "aa".repeat(32), online: true, rtt_ms: 4, relay_hops: 0 }],
    obf_mode: "v3-xor",
    pq_kem: "ML-KEM-768",
    obf_genome: { generation: 5, action_tree: ["pad", "split"] },
    udp_hop: { enabled: true, current_port: 49210, interval_sec: 15 },
  });
  assert.equal(lan.verdictVariant, "ok");
  assert.ok(lan.verdict.includes("局域网直连"));
  assert.ok(lan.verdict.includes("4ms"));
  assert.ok(lan.verdict.includes("流量不出境"));
  const genomePill = lan.pills.find((p) => p.id === "obf_genome");
  assert.ok(genomePill.label.includes("Gen 5"));
  assert.ok(genomePill.label.includes("ActionTree"));
  const hopPill = lan.pills.find((p) => p.id === "udp_hop");
  assert.ok(hopPill.label.includes("已开启"));
  assert.ok(hopPill.label.includes("49210"));

  const pub = formatPathDiagnosticVerdict({
    rtt_ms: 28,
    relay_hops: 0,
    active_peer_endpoints: [{ path_tier: "DirectPublicIpv4", rtt_ms: 28 }],
    peers: [{ node_id: "bb".repeat(32), online: true, rtt_ms: 28, relay_hops: 0 }],
  });
  assert.equal(pub.verdictVariant, "ok");
  assert.ok(pub.verdict.includes("公网直连"));
  assert.ok(pub.verdict.includes("28ms"));
  assert.ok(pub.pills.find((p) => p.id === "obf_genome").label.includes("待探测"));
  assert.ok(pub.pills.find((p) => p.id === "udp_hop").label.includes("未开启"));

  const empty = formatPathDiagnosticVerdict({ peers: [] });
  assert.equal(empty.verdictVariant, "neutral");
  assert.ok(empty.verdict.includes("尚未发现对端"));
});
