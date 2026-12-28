import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildExitOptions,
  createDemoClientStatus,
  formatBytes,
  normalizeClientStatus,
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

test("static client-web assets expose required UI sections and API hooks", () => {
  const html = fs.readFileSync(path.join(CLIENT_ROOT, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(CLIENT_ROOT, "styles.css"), "utf8");
  const js = fs.readFileSync(path.join(CLIENT_ROOT, "client.mjs"), "utf8");

  assert.ok(html.includes("一键入网"));
  assert.ok(html.includes("连接状态"));
  assert.ok(html.includes("出口节点切换"));
  assert.ok(html.includes("实验性 / 待真机验证"));
  assert.ok(css.includes(".client-shell"));
  assert.ok(js.includes("/api/client/join"));
  assert.ok(js.includes("/api/health"));
  assert.ok(js.includes("/api/status"));
  assert.ok(!js.includes("localStorage"));
});
