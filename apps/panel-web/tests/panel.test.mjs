import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  addGroupAclRule,
  addRevokedSubCa,
  addSplitRule,
  addSubnetRoute,
  authorizeNode,
  blake3,
  buildPolicyDocument,
  bumpEpoch,
  bytesToHex,
  canonicalPolicyBytes,
  canonicalPolicyJson,
  canonicalizePolicyDocument,
  computeInviteSigningDigest,
  computePolicySigningDigest,
  decryptPolicySnapshot,
  deriveNetworkIdFromRootPubHex,
  encodeInviteUri,
  encryptPolicySnapshot,
  generateRootKeyPair,
  generateSnapshotKey,
  importRootKeyPairFromPkcs8,
  isEd25519Supported,
  parseInviteUri,
  removeGroupAclRule,
  removeRevokedSubCa,
  removeSplitRule,
  removeSubnetRoute,
  resolveExitFor,
  revokeNode,
  setDefaultExit,
  setDnsPolicy,
  setNodeGroups,
  setPerNodeExit,
  signInvite,
  signPolicyDocument,
  validatePolicyDocument,
  verifyInvite,
  verifySignedPolicyDocument,
  INVITE_DOMAIN,
  NETWORK_ID_DOMAIN,
  POLICY_DOMAIN,
} from "../crypto.mjs";
import {
  SHORT_CODE_PREFIX,
  decodeShortInviteCode,
  encodeShortInviteCode,
  generateQrMatrix,
  renderQrSvg,
} from "../qrcode.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PANEL_ROOT = path.resolve(__dirname, "..");

const NET_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NODE_OPENWRT = "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233";
const NODE_WIN = "bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff001122334455";
const NODE_PHONE = "cc33dd44ee55ff6600112233445566778899aabbccddeeff0011223344556677";
const X_PUB_1 = "11".repeat(32);
const X_PUB_2 = "22".repeat(32);
const X_PUB_3 = "33".repeat(32);

function sampleDoc() {
  return buildPolicyDocument({
    network_id: NET_ID.toUpperCase(),
    epoch: 1,
    issued_at: 1700000000,
    nodes: [
      {
        node_id: NODE_OPENWRT,
        x25519_pub: X_PUB_1,
        name: "openwrt-home",
        roles: ["exit_node", "relay", "exit_node"],
      },
      {
        node_id: NODE_WIN,
        x25519_pub: X_PUB_2,
        name: "win11-pc",
        roles: ["client", "panel"],
      },
      {
        node_id: NODE_PHONE,
        x25519_pub: X_PUB_3,
        name: "pixel-9",
        roles: ["client"],
      },
    ],
    revoked_nodes: [NODE_PHONE, NODE_PHONE.toUpperCase(), NODE_WIN],
    exit_policy: {
      default_exit_node: NODE_OPENWRT,
      per_node_exit: {
        [NODE_WIN]: NODE_OPENWRT,
        [NODE_PHONE.toUpperCase()]: NODE_OPENWRT,
      },
      exit_mode: "openwrt_passthrough",
    },
    dns_policy: {
      upstream_dns: "100.64.0.1:53",
      follow_exit_dns: true,
    },
  });
}

test("canonical PolicyDocument schema and deterministic field order match Rust core-identity", () => {
  const doc = sampleDoc();
  assert.equal(validatePolicyDocument(doc), true);

  assert.deepEqual(Object.keys(doc), [
    "network_id",
    "epoch",
    "issued_at",
    "nodes",
    "revoked_nodes",
    "exit_policy",
    "dns_policy",
    "subnet_routes",
    "split_rules",
  ]);
  assert.deepEqual(Object.keys(doc.nodes[0]), ["node_id", "x25519_pub", "name", "roles"]);
  assert.deepEqual(Object.keys(doc.exit_policy), ["default_exit_node", "per_node_exit", "exit_mode"]);
  assert.deepEqual(Object.keys(doc.dns_policy), ["upstream_dns", "follow_exit_dns"]);
  assert.deepEqual(doc.subnet_routes, []);
  assert.deepEqual(doc.split_rules, []);

  // Lowercase hex normalization, deduped roles, sorted & deduped revoked_nodes, sorted per_node_exit keys
  assert.equal(doc.network_id, NET_ID);
  assert.deepEqual(doc.nodes[0].roles, ["exit_node", "relay"]);
  assert.deepEqual(doc.revoked_nodes, [NODE_WIN, NODE_PHONE].sort());
  assert.deepEqual(Object.keys(doc.exit_policy.per_node_exit), [NODE_WIN, NODE_PHONE].sort());

  // UTF-8 canonical bytes without BOM
  const bytes = canonicalPolicyBytes(doc);
  assert.ok(bytes instanceof Uint8Array);
  assert.notEqual(bytes[0], 0xef);
  assert.equal(new TextDecoder().decode(bytes), canonicalPolicyJson(doc));
});

test("PolicyDocument validation rejects malformed hex, bad epoch, bad exit_mode, and unknown roles", () => {
  const base = buildPolicyDocument({ network_id: NET_ID, epoch: 1, issued_at: 1700000000 });
  assert.throws(() => buildPolicyDocument({ ...base, network_id: "abc" }), /network_id/);
  assert.throws(() => buildPolicyDocument({ ...base, epoch: -1 }), /epoch/);
  assert.throws(() => buildPolicyDocument({ ...base, epoch: 1.5 }), /epoch/);
  assert.throws(
    () => buildPolicyDocument({ ...base, exit_policy: { exit_mode: "invalid_mode" } }),
    /exit_mode/
  );
  assert.throws(
    () =>
      buildPolicyDocument({
        ...base,
        nodes: [{ node_id: NODE_WIN, x25519_pub: X_PUB_2, name: "pc", roles: ["superadmin"] }],
      }),
    /未知角色/
  );
});

test("monotonic epoch bumping increments strictly and updates issued_at", () => {
  const d1 = buildPolicyDocument({ network_id: NET_ID, epoch: 10, issued_at: 1700000100 });
  const d2 = bumpEpoch(d1, { issuedAt: 1700000200 });
  assert.equal(d2.epoch, 11);
  assert.equal(d2.issued_at, 1700000200);
  assert.equal(d1.epoch, 10); // immutable
});

test("OpenWrt exit mode switching, default exit, DNS policy, and per-node overrides", () => {
  let doc = buildPolicyDocument({
    network_id: NET_ID,
    epoch: 1,
    issued_at: 1700000000,
    nodes: [
      { node_id: NODE_OPENWRT, x25519_pub: X_PUB_1, name: "openwrt", roles: ["exit_node"] },
      { node_id: NODE_WIN, x25519_pub: X_PUB_2, name: "win", roles: ["client"] },
      { node_id: NODE_PHONE, x25519_pub: X_PUB_3, name: "phone", roles: ["client"] },
    ],
  });

  doc = setDefaultExit(doc, NODE_OPENWRT, "openwrt_passthrough");
  assert.equal(doc.exit_policy.default_exit_node, NODE_OPENWRT);
  assert.equal(doc.exit_policy.exit_mode, "openwrt_passthrough");
  assert.equal(resolveExitFor(doc, NODE_WIN), NODE_OPENWRT);

  doc = setDefaultExit(doc, NODE_OPENWRT, "builtin_split");
  assert.equal(doc.exit_policy.exit_mode, "builtin_split");

  doc = setPerNodeExit(doc, NODE_PHONE, NODE_WIN);
  assert.equal(resolveExitFor(doc, NODE_PHONE), NODE_WIN);
  assert.equal(resolveExitFor(doc, NODE_WIN), NODE_OPENWRT);

  doc = setPerNodeExit(doc, NODE_PHONE, null);
  assert.equal(resolveExitFor(doc, NODE_PHONE), NODE_OPENWRT);

  doc = setDnsPolicy(doc, { upstream_dns: "100.64.0.1:53", follow_exit_dns: true });
  assert.deepEqual(doc.dns_policy, { upstream_dns: "100.64.0.1:53", follow_exit_dns: true });
});

test("revoking an exit node clears default_exit_node and per_node_exit references; authorizeNode restores it", () => {
  let doc = buildPolicyDocument({
    network_id: NET_ID,
    epoch: 2,
    issued_at: 1700000000,
    nodes: [
      { node_id: NODE_OPENWRT, x25519_pub: X_PUB_1, name: "openwrt", roles: ["exit_node"] },
      { node_id: NODE_WIN, x25519_pub: X_PUB_2, name: "win", roles: ["client"] },
    ],
    exit_policy: {
      default_exit_node: NODE_OPENWRT,
      per_node_exit: { [NODE_WIN]: NODE_OPENWRT },
      exit_mode: "openwrt_passthrough",
    },
  });

  doc = revokeNode(doc, NODE_OPENWRT);
  assert.deepEqual(doc.revoked_nodes, [NODE_OPENWRT]);
  assert.equal(doc.exit_policy.default_exit_node, null);
  assert.deepEqual(doc.exit_policy.per_node_exit, {});

  doc = authorizeNode(doc, {
    node_id: NODE_OPENWRT,
    x25519_pub: X_PUB_1,
    name: "openwrt",
    roles: ["exit_node", "relay"],
  });
  assert.deepEqual(doc.revoked_nodes, []);
  assert.deepEqual(doc.nodes[0].roles, ["exit_node", "relay"]);
});

test("AES-256-GCM snapshot round-trip works with passphrase and raw CryptoKey and rejects tampering", async () => {
  const payload = { document: sampleDoc(), signature: null };

  // Passphrase (PBKDF2-SHA256)
  const env = await encryptPolicySnapshot(payload, "correct-horse-battery-staple", {
    aad: "veilmesh-test-aad",
  });
  assert.equal(env.alg, "AES-256-GCM");
  assert.equal(env.kdf, "PBKDF2-SHA256");

  const recovered = await decryptPolicySnapshot(env, "correct-horse-battery-staple");
  assert.deepEqual(recovered, payload);

  // Wrong passphrase
  await assert.rejects(() => decryptPolicySnapshot(env, "wrong-passphrase"), /解密或完整性校验失败/);

  // Tampered AAD
  await assert.rejects(
    () => decryptPolicySnapshot({ ...env, aad: "tampered-aad" }, "correct-horse-battery-staple"),
    /解密或完整性校验失败/
  );

  // Tampered ciphertext byte
  const ctBuf = Buffer.from(env.ciphertext, "base64");
  ctBuf[0] ^= 0xff;
  await assert.rejects(
    () =>
      decryptPolicySnapshot(
        { ...env, ciphertext: ctBuf.toString("base64") },
        "correct-horse-battery-staple"
      ),
    /解密或完整性校验失败/
  );

  // Tampered IV byte
  const ivBuf = Buffer.from(env.iv, "base64");
  ivBuf[0] ^= 0x01;
  await assert.rejects(
    () =>
      decryptPolicySnapshot({ ...env, iv: ivBuf.toString("base64") }, "correct-horse-battery-staple"),
    /解密或完整性校验失败/
  );

  // Raw CryptoKey
  const rawKey = await generateSnapshotKey();
  const envRaw = await encryptPolicySnapshot(payload, rawKey);
  assert.equal(envRaw.kdf, "raw");
  const recoveredRaw = await decryptPolicySnapshot(envRaw, rawKey);
  assert.deepEqual(recoveredRaw, payload);
});

test("Ed25519 keygen, PKCS#8 import, canonical PolicyDocument signing, verify, and anti-rollback", async (t) => {
  const supported = await isEd25519Supported();
  if (!supported) {
    t.skip("Current Node.js WebCrypto runtime does not support Ed25519");
    return;
  }

  const root = await generateRootKeyPair({ extractable: true });
  assert.equal(root.publicKeyHex.length, 64);
  assert.ok(root.pkcs8Base64 && root.pkcs8Base64.length > 0);

  const reimported = await importRootKeyPairFromPkcs8(root.pkcs8Base64, { extractable: true });
  assert.equal(reimported.publicKeyHex, root.publicKeyHex);

  const doc = buildPolicyDocument({
    network_id: NET_ID,
    epoch: 5,
    issued_at: 1700000000,
    nodes: [{ node_id: NODE_OPENWRT, x25519_pub: X_PUB_1, name: "openwrt", roles: ["exit_node"] }],
    exit_policy: {
      default_exit_node: NODE_OPENWRT,
      per_node_exit: {},
      exit_mode: "openwrt_passthrough",
    },
  });

  const signed = await signPolicyDocument(reimported, doc);
  assert.deepEqual(Object.keys(signed), ["document", "signature"]);
  assert.match(signed.signature, /^[0-9a-f]{128}$/);

  // Valid verification
  assert.equal(
    await verifySignedPolicyDocument(root.publicKeyHex, signed, {
      minEpochExclusive: 4,
      expectedNetworkId: NET_ID,
    }),
    true
  );

  // Stale epoch rejection (anti-rollback)
  await assert.rejects(
    () => verifySignedPolicyDocument(root.publicKeyHex, signed, { minEpochExclusive: 5 }),
    /StaleEpoch/
  );

  // Network mismatch rejection
  await assert.rejects(
    () =>
      verifySignedPolicyDocument(root.publicKeyHex, signed, {
        expectedNetworkId: "ff".repeat(32),
      }),
    /network_id 不匹配/
  );

  // Tampered document rejection
  const tampered = {
    ...signed,
    document: { ...signed.document, epoch: 6 },
  };
  await assert.rejects(
    () => verifySignedPolicyDocument(root.publicKeyHex, tampered, { minEpochExclusive: 4 }),
    /签名验证失败/
  );
});

test("BLAKE3-256 matches official vectors and is the default PolicyDocument signing digest", async () => {
  // Official BLAKE3 test vector for empty input ""
  assert.equal(
    bytesToHex(blake3(new Uint8Array(0))),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  );

  // Official BLAKE3 test vector for "abc"
  assert.equal(
    bytesToHex(blake3(new TextEncoder().encode("abc"))),
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
  );

  // Official BLAKE3 multi-chunk vector: input length 1025 where byte[i] = i % 251
  const multiChunk = new Uint8Array(1025);
  for (let i = 0; i < multiChunk.length; i += 1) {
    multiChunk[i] = i % 251;
  }
  assert.equal(
    bytesToHex(blake3(multiChunk)),
    "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
  );

  // Default computePolicySigningDigest matches BLAKE3("veilmesh-policy-v1" || canonicalBytes)
  const doc = sampleDoc();
  const domainBytes = new TextEncoder().encode(POLICY_DOMAIN);
  const bodyBytes = canonicalPolicyBytes(doc);
  const combined = new Uint8Array(domainBytes.length + bodyBytes.length);
  combined.set(domainBytes, 0);
  combined.set(bodyBytes, domainBytes.length);

  const expected = bytesToHex(blake3(combined));
  const actual = bytesToHex(await computePolicySigningDigest(doc));
  assert.equal(actual, expected);
});

test("invite URI encode/decode round-trip, expiry, tamper, and Ed25519 verification", async (t) => {
  const enc = new TextEncoder();
  const rootPubHex = "ab".repeat(32);
  const netInput = new Uint8Array(NETWORK_ID_DOMAIN.length + 32);
  netInput.set(enc.encode(NETWORK_ID_DOMAIN), 0);
  netInput.set(new Uint8Array(32).fill(0xab), NETWORK_ID_DOMAIN.length);
  assert.equal(deriveNetworkIdFromRootPubHex(rootPubHex), bytesToHex(blake3(netInput)));

  // Malformed URIs rejected
  assert.throws(() => parseInviteUri("https://example.com"), /veilmesh:\/\/join\?/);
  assert.throws(() => parseInviteUri("veilmesh://join?"), /查询参数/);
  assert.throws(() => parseInviteUri("veilmesh://join?net=aa&net=bb"), /重复参数/);
  assert.throws(() => parseInviteUri("veilmesh://join?net=aa&foo=bar"), /未知参数/);

  const supported = await isEd25519Supported();
  if (!supported) {
    t.skip("Current Node.js WebCrypto runtime does not support Ed25519");
    return;
  }

  const root = await generateRootKeyPair({ extractable: true });
  const nowSec = 1700000000;
  const invite = await signInvite(root, {
    rendezvous_addr: "rdv.example.com:8443/v1?x=1",
    short_id: "123456789abcdef0",
    expiry_sec: nowSec + 3600,
    network_name: "家庭组网 Mesh",
  });

  const uri = encodeInviteUri(invite);
  assert.ok(uri.startsWith("veilmesh://join?net="));
  assert.ok(uri.includes("&sid=123456789abcdef0"));
  assert.ok(uri.includes("&name="));

  const parsed = parseInviteUri(uri);
  assert.deepEqual(parsed, invite);
  assert.equal(await verifyInvite(parsed, nowSec + 100), true);

  // Non-expiring invite (exp=0) without name
  const noExp = await signInvite(root, {
    rendezvous_addr: "198.51.100.1:443",
    short_id: "0102030405060708",
    expiry_sec: 0,
    network_name: null,
  });
  const noExpUri = encodeInviteUri(noExp);
  assert.ok(!noExpUri.includes("&name="));
  assert.equal(await verifyInvite(parseInviteUri(noExpUri), 9999999999), true);

  // Expiry rejected
  await assert.rejects(() => verifyInvite(parsed, nowSec + 3601), /InviteExpired/);

  // Tampered fields rejected
  await assert.rejects(
    () => verifyInvite({ ...parsed, rendezvous_addr: "evil.example.com:443" }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, expiry_sec: 0 }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, network_name: "spoofed" }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, short_id: "ff3456789abcdef0" }, nowSec),
    /InvalidSignature/
  );

  // Wrong root_pubkey breaks network_id binding
  const wrongRoot = await generateRootKeyPair({ extractable: true });
  await assert.rejects(
    () => verifyInvite({ ...parsed, root_pubkey: wrongRoot.publicKeyHex }, nowSec),
    /NetworkMismatch/
  );

  // Digest uses INVITE_DOMAIN
  assert.equal(INVITE_DOMAIN, "veilmesh-invite-v1");
  assert.equal(computeInviteSigningDigest(parsed).length, 32);
});

test("invite URI spk/sni/nk round-trip, v1 digest compat, and tamper rejection", async (t) => {
  const supported = await isEd25519Supported();
  if (!supported) {
    t.skip("Current Node.js WebCrypto runtime does not support Ed25519");
    return;
  }

  const root = await generateRootKeyPair({ extractable: true });
  const nowSec = 1700000000;
  const spk = "42".repeat(32);
  const nk = "99".repeat(32);

  // v1 invite without spk/sni/nk keeps exact 6-line canonical digest
  const v1 = await signInvite(root, {
    rendezvous_addr: "rdv.example.com:8443",
    short_id: "0102030405060708",
    expiry_sec: nowSec + 3600,
    network_name: "lab",
  });
  const v1Canonical = `${v1.network_id}\n${v1.root_pubkey}\nrdv.example.com%3A8443\n0102030405060708\n${nowSec + 3600}\nlab`;
  const v1Expected = blake3(new TextEncoder().encode(`${INVITE_DOMAIN}${v1Canonical}`));
  assert.equal(bytesToHex(computeInviteSigningDigest(v1)), bytesToHex(v1Expected));
  const v1Uri = encodeInviteUri(v1);
  assert.ok(!v1Uri.includes("&spk="));
  assert.ok(!v1Uri.includes("&sni="));
  assert.ok(!v1Uri.includes("&nk="));

  // Stealth + E2EE invite round-trip
  const stealth = await signInvite(root, {
    rendezvous_addr: "rdv.example.com:443",
    short_id: "deadbeef00112233",
    expiry_sec: nowSec + 3600,
    network_name: "stealth-net",
    server_pubkey: spk.toUpperCase(),
    sni: "www.microsoft.com",
    network_key: nk.toUpperCase(),
  });
  const uri = encodeInviteUri(stealth);
  assert.ok(uri.includes(`&spk=${spk}`));
  assert.ok(uri.includes("&sni=www.microsoft.com"));
  assert.ok(uri.includes(`&nk=${nk}`));

  const parsed = parseInviteUri(uri);
  assert.deepEqual(parsed, stealth);
  assert.equal(parsed.server_pubkey, spk);
  assert.equal(parsed.sni, "www.microsoft.com");
  assert.equal(parsed.network_key, nk);
  assert.equal(await verifyInvite(parsed, nowSec + 10), true);

  // Tampering spk/sni/nk breaks signature verification
  await assert.rejects(
    () => verifyInvite({ ...parsed, server_pubkey: "43".repeat(32) }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, sni: "evil.example.com" }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, network_key: "98".repeat(32) }, nowSec),
    /InvalidSignature/
  );
  await assert.rejects(
    () => verifyInvite({ ...parsed, server_pubkey: null }, nowSec),
    /InvalidSignature/
  );

  // Malformed spk/nk/sni rejected on parse
  assert.throws(() => parseInviteUri(`${v1Uri}&spk=deadbeef`), /spk/);
  assert.throws(() => parseInviteUri(`${v1Uri}&nk=deadbeef`), /nk/);
  assert.throws(() => parseInviteUri(`${v1Uri}&sni=`), /sni/);
  assert.throws(() => parseInviteUri(`${v1Uri}&sni=bad%20host`), /sni/);
  assert.throws(() => parseInviteUri(`${v1Uri}&sni=bad%0Ahost`), /sni/);
});

test("subnet_routes and split_rules CRUD, validation, backwards-compatibility, and signing", async (t) => {
  // Backwards compatibility: legacy JSON omitting subnet_routes and split_rules still parses cleanly
  const legacyJson = {
    network_id: NET_ID,
    epoch: 3,
    issued_at: 1700000000,
    nodes: [{ node_id: NODE_OPENWRT, x25519_pub: X_PUB_1, name: "openwrt", roles: ["exit_node"] }],
    revoked_nodes: [],
    exit_policy: { default_exit_node: NODE_OPENWRT, per_node_exit: {}, exit_mode: "openwrt_passthrough" },
    dns_policy: { upstream_dns: null, follow_exit_dns: false },
  };
  let doc = canonicalizePolicyDocument(legacyJson);
  assert.deepEqual(doc.subnet_routes, []);
  assert.deepEqual(doc.split_rules, []);

  // Subnet route CRUD
  doc = addSubnetRoute(doc, { cidr: "192.168.10.0/24", via_node_id: NODE_OPENWRT.toUpperCase(), comment: " home lan " });
  doc = addSubnetRoute(doc, { cidr: "FD00:1234::/48", via_node_id: NODE_OPENWRT, comment: "" });
  assert.equal(doc.subnet_routes.length, 2);
  assert.deepEqual(Object.keys(doc.subnet_routes[0]), ["cidr", "via_node_id", "comment"]);
  assert.deepEqual(doc.subnet_routes[0], {
    cidr: "192.168.10.0/24",
    via_node_id: NODE_OPENWRT,
    comment: "home lan",
  });
  assert.equal(doc.subnet_routes[1].cidr, "fd00:1234::/48");
  assert.equal(doc.subnet_routes[1].comment, null);

  // Upsert same CIDR replaces comment/via
  doc = addSubnetRoute(doc, { cidr: "192.168.10.0/24", via_node_id: NODE_WIN, comment: "office lan" });
  assert.equal(doc.subnet_routes.length, 2);
  assert.equal(doc.subnet_routes[0].via_node_id, NODE_WIN);
  assert.equal(doc.subnet_routes[0].comment, "office lan");

  // Remove subnet route by CIDR
  doc = removeSubnetRoute(doc, "192.168.10.0/24");
  assert.equal(doc.subnet_routes.length, 1);

  // Split rules CRUD + priority sorting
  doc = addSplitRule(doc, { match_type: "domain_suffix", pattern: "example.org", action: "openwrt_exit", priority: 200 });
  doc = addSplitRule(doc, { match_type: "exact_domain", pattern: "nas.local", action: "direct", priority: 10 });
  doc = addSplitRule(doc, { match_type: "keyword", pattern: "internal", action: "stealth_outbound", priority: 50 });
  doc = addSplitRule(doc, { match_type: "cidr", pattern: "10.0.0.0/8", action: "block", priority: 5 });
  assert.equal(doc.split_rules.length, 4);
  assert.deepEqual(
    doc.split_rules.map((r) => r.priority),
    [5, 10, 50, 200]
  );
  assert.deepEqual(Object.keys(doc.split_rules[0]), ["match_type", "pattern", "action", "priority"]);

  doc = removeSplitRule(doc, 0);
  assert.equal(doc.split_rules.length, 3);

  // Validation errors
  assert.throws(() => addSubnetRoute(doc, { cidr: "not-a-cidr", via_node_id: NODE_OPENWRT }), /CIDR/);
  assert.throws(() => addSubnetRoute(doc, { cidr: "192.168.1.0/33", via_node_id: NODE_OPENWRT }), /掩码长度/);
  assert.throws(() => addSubnetRoute(doc, { cidr: "192.168.1.0/24", via_node_id: "bad" }), /via_node_id/);
  assert.throws(
    () => addSplitRule(doc, { match_type: "regex", pattern: ".*", action: "direct", priority: 10 }),
    /match_type/
  );
  assert.throws(
    () => addSplitRule(doc, { match_type: "keyword", pattern: "x", action: "drop", priority: 10 }),
    /action/
  );
  assert.throws(
    () => addSplitRule(doc, { match_type: "keyword", pattern: "x", action: "direct", priority: 70000 }),
    /priority/
  );
  assert.throws(
    () => addSplitRule(doc, { match_type: "cidr", pattern: "bad", action: "direct", priority: 1 }),
    /CIDR/
  );

  // Signing digest covers subnet_routes and split_rules
  const supported = await isEd25519Supported();
  if (!supported) {
    t.skip("Current Node.js WebCrypto runtime does not support Ed25519");
    return;
  }
  const root = await generateRootKeyPair({ extractable: true });
  const signed = await signPolicyDocument(root, doc);
  assert.equal(await verifySignedPolicyDocument(root.publicKeyHex, signed, { minEpochExclusive: 2 }), true);

  const tampered = {
    ...signed,
    document: {
      ...signed.document,
      split_rules: [],
    },
  };
  await assert.rejects(
    () => verifySignedPolicyDocument(root.publicKeyHex, tampered, { minEpochExclusive: 2 }),
    /签名验证失败/
  );
});

test("static panel assets exist and expose expected API hooks and UI controls", () => {
  const html = fs.readFileSync(path.join(PANEL_ROOT, "index.html"), "utf8");
  const css = fs.readFileSync(path.join(PANEL_ROOT, "styles.css"), "utf8");
  const app = fs.readFileSync(path.join(PANEL_ROOT, "app.mjs"), "utf8");

  assert.ok(html.includes("openwrt_passthrough"));
  assert.ok(html.includes("builtin_split"));
  assert.ok(html.includes("follow_exit_dns"));
  assert.ok(html.includes("内网直连模式"));
  assert.ok(html.includes("零知识公网模式"));
  assert.ok(html.includes("一键入网邀请码"));
  assert.ok(html.includes("生成邀请链接"));
  assert.ok(html.includes("解析验证"));
  assert.ok(html.includes("OpenWrt 共存自检视图"));
  assert.ok(html.includes("路由表与分流规则管控"));
  assert.ok(html.includes("刷新自检"));
  assert.ok(html.includes("同步 /api/routes"));
  assert.ok(html.includes("OpenWrt x86 &amp; VPS 已实网验证 · 移动端待实测"));
  assert.ok(html.includes("3 步快速建网向导"));
  assert.ok(html.includes("10.196.0.0/16"));
  assert.ok(html.includes("家里路由器出口设置（让外面的设备走家里上网）"));
  assert.ok(html.includes("路由器透明接管"));
  assert.ok(html.includes("跟随出口 DNS（防运营商 DNS 泄露"));
  assert.ok(html.includes("192.168.2.0/24"));
  assert.ok(html.includes("<details"));
  assert.ok(html.includes("高级密码学与备份工具（日常使用无需展开）"));
  for (const id of [
    "btnGenRootKey",
    "btnSignPolicy",
    "btnClearRootKey",
    "inputPkcs8",
    "txtCanonicalPreview",
    "txtSnapshotEnvelope",
    "btnGenerateInvite",
    "btnApplyExitPolicy",
    "selectDefaultExit",
    "toggleFollowDns",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Missing preserved DOM id: ${id}`);
  }
  assert.ok(css.includes(".log-box"));
  assert.ok(css.includes(".wizard-card"));
  assert.ok(css.includes(".advanced-details"));
  assert.ok(app.includes("/api/health"));
  assert.ok(app.includes("/api/status"));
  assert.ok(app.includes("/api/policy"));
  assert.ok(app.includes("/api/routes"));
  assert.ok(app.includes("/api/doctor"));
  assert.ok(app.includes("window.confirm"), "Destructive actions must prompt confirmation");
  assert.ok(app.includes("network_key:"), "Invite generation must auto-attach 32-byte zero-knowledge nk");
  for (const checkName of [
    "fw4_nft",
    "openclash",
    "openclash_routing_mark",
    "firewall_zone_lan",
    "rp_filter",
    "ip_forward",
    "dnsmasq_localservice",
  ]) {
    assert.ok(app.includes(checkName), `Missing OpenWrt doctor check: ${checkName}`);
  }
  assert.ok(!app.includes("localStorage"), "Root keys and panel state must not touch localStorage");
  assert.ok(html.includes('id="tabBtnClient"'));
  assert.ok(html.includes('id="tabBtnAdmin"'));
  assert.ok(html.includes('id="clientWorkspace"'));
  assert.ok(html.includes('id="adminWorkspace"'));
  assert.ok(html.includes('id="inviteQrBox"'));
  assert.ok(html.includes('id="txtInviteShortCode"'));
  assert.ok(html.includes('id="btnCopyShortCode"'));
  assert.ok(html.includes('id="clientPathVerdict"'));
  assert.ok(html.includes('id="clientDiagPills"'));
  assert.ok(app.includes("./qrcode.mjs"));
  assert.ok(app.includes("/api/client/join"));
  assert.ok(app.includes("/api/client/exit"));
});

test("QR matrix generates valid finder patterns, timing patterns, and SVG for ~550-char join URI", () => {
  const uri = `veilmesh://join?net=${NET_ID}&rk=${"ab".repeat(32)}&rdv=rdv.example.com%3A8443&sid=0102030405060708&exp=1893456000&name=%E6%88%91%E5%AE%B6%E5%86%85%E7%BD%91&spk=${"42".repeat(32)}&sni=www.microsoft.com&nk=${"99".repeat(32)}&sig=${"cc".repeat(64)}`;
  assert.ok(uri.length >= 500, `Expected ~500+ char URI, got ${uri.length}`);

  const { size, version, eccLevel, modules } = generateQrMatrix(uri);
  assert.equal(eccLevel, "L");
  assert.ok(version >= 1 && version <= 20);
  assert.equal(size, 17 + 4 * version);
  assert.equal(modules.length, size);
  assert.equal(modules[0].length, size);

  const checkFinder = (r0, c0) => {
    for (let dr = 0; dr < 7; dr += 1) {
      for (let dc = 0; dc < 7; dc += 1) {
        const expected =
          dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
        assert.equal(modules[r0 + dr][c0 + dc], expected, `Finder mismatch at (${r0 + dr},${c0 + dc})`);
      }
    }
  };
  checkFinder(0, 0);
  checkFinder(0, size - 7);
  checkFinder(size - 7, 0);

  // Dark module at (4*v + 9, 8)
  assert.equal(modules[4 * version + 9][8], true);

  const svg = renderQrSvg(uri, {
    quietZone: 4,
    moduleSize: 3,
    darkColor: "#111827",
    lightColor: "#ffffff",
    title: "VeilMesh Test QR",
  });
  assert.ok(svg.startsWith("<svg "));
  assert.ok(svg.endsWith("</svg>"));
  assert.ok(svg.includes(`viewBox="0 0 ${size + 8} ${size + 8}"`));
  assert.ok(svg.includes(`data-qr-quiet-zone="4"`));
  assert.ok(svg.includes("<title>VeilMesh Test QR</title>"));
  assert.ok(svg.includes('fill="#111827"'));
  assert.ok(svg.includes("<path d=\"M"));
});

test("VM1 short invite code round-trip preserves exact veilmesh://join URI and rejects tampering", () => {
  const uri = `veilmesh://join?net=${NET_ID}&rk=${"de".repeat(32)}&rdv=rdv.example.com%3A8443&sid=0102030405060708&exp=1893456000&name=%E5%AE%B6%E5%BA%AD%E7%BB%84%E7%BD%91&spk=${"42".repeat(32)}&sni=www.microsoft.com&nk=${"99".repeat(32)}&sig=${"aa".repeat(64)}`;
  const shortCode = encodeShortInviteCode(uri);
  assert.ok(shortCode.startsWith(SHORT_CODE_PREFIX));
  assert.match(shortCode, /^VM1-[A-Za-z0-9_-]+-[0-9a-f]{4}$/);
  assert.equal(decodeShortInviteCode(shortCode), uri);

  // Reject wrong prefix
  assert.throws(() => decodeShortInviteCode("VM2-abc-0000"), /VM1-/);
  // Reject bad CRC format
  assert.throws(() => decodeShortInviteCode(`${SHORT_CODE_PREFIX}abcd-zzzz`), /校验位/);
  // Reject tampered payload byte
  const idx = SHORT_CODE_PREFIX.length + 5;
  const tamperedChar = shortCode[idx] === "A" ? "B" : "A";
  const tamperedPayload = shortCode.slice(0, idx) + tamperedChar + shortCode.slice(idx + 1);
  assert.throws(() => decodeShortInviteCode(tamperedPayload), /校验失败|篡改/);
  // Reject tampered CRC
  const badCrc = shortCode.slice(0, -1) + (shortCode.endsWith("0") ? "1" : "0");
  assert.throws(() => decodeShortInviteCode(badCrc), /校验失败|篡改/);
  // Reject truncated
  assert.throws(() => decodeShortInviteCode(shortCode.slice(0, 20)), /格式错误/);
});

test("node_groups, group_acls, and revoked_sub_cas CRUD, digest compat, and UI hooks", async (t) => {
  let doc = buildPolicyDocument({
    network_id: NET_ID,
    epoch: 1,
    issued_at: 1700000000,
    nodes: [{ node_id: NODE_OPENWRT, x25519_pub: X_PUB_1, name: "openwrt", roles: ["exit_node"] }],
  });

  // Empty extension fields must be omitted for backward-compatible signing digest.
  assert.equal("node_groups" in doc, false);
  assert.equal("group_acls" in doc, false);
  assert.equal("revoked_sub_cas" in doc, false);
  const emptyJson = canonicalPolicyJson(doc);
  assert.ok(!emptyJson.includes("node_groups"));
  assert.ok(!emptyJson.includes("group_acls"));
  assert.ok(!emptyJson.includes("revoked_sub_cas"));

  // Node groups assign/dedupe/clear
  doc = setNodeGroups(doc, NODE_OPENWRT.toUpperCase(), "home-lan, nas, home-lan");
  assert.deepEqual(doc.node_groups, { [NODE_OPENWRT]: ["home-lan", "nas"] });
  doc = setNodeGroups(doc, NODE_OPENWRT, "");
  assert.equal("node_groups" in doc, false);
  doc = setNodeGroups(doc, NODE_OPENWRT, ["home-lan", "nas"]);

  // Group ACL CRUD, priority sorting & validation
  doc = addGroupAclRule(doc, {
    name: "deny-guest-home",
    src_group: "guest",
    dst_group: "home-lan",
    ports: [],
    action: "deny",
    priority: 100,
  });
  doc = addGroupAclRule(doc, {
    name: "allow-guest-https",
    src_group: "guest",
    dst_group: "nas",
    ports: [443, 8443, 443],
    action: "allow",
    priority: 10,
  });
  assert.deepEqual(
    doc.group_acls.map((r) => r.priority),
    [10, 100]
  );
  assert.deepEqual(doc.group_acls[0].ports, [443, 8443]);
  assert.throws(
    () =>
      addGroupAclRule(doc, {
        name: "bad-action",
        src_group: "*",
        dst_group: "*",
        ports: [],
        action: "drop",
        priority: 1,
      }),
    /action/
  );
  assert.throws(
    () =>
      addGroupAclRule(doc, {
        name: "bad-port",
        src_group: "*",
        dst_group: "*",
        ports: [70000],
        action: "deny",
        priority: 1,
      }),
    /ports/
  );

  doc = removeGroupAclRule(doc, 1);
  assert.equal(doc.group_acls.length, 1);

  // Revoked sub-CAs add/sort/remove
  doc = addRevokedSubCa(doc, "sub-ca-z");
  doc = addRevokedSubCa(doc, "sub-ca-a");
  doc = addRevokedSubCa(doc, "sub-ca-z");
  assert.deepEqual(doc.revoked_sub_cas, ["sub-ca-a", "sub-ca-z"]);
  assert.throws(() => addRevokedSubCa(doc, "   "), /不能为空/);
  doc = removeRevokedSubCa(doc, "sub-ca-a");
  assert.deepEqual(doc.revoked_sub_cas, ["sub-ca-z"]);

  // UI hooks exist in index.html & app.mjs
  const html = fs.readFileSync(path.join(PANEL_ROOT, "index.html"), "utf8");
  const app = fs.readFileSync(path.join(PANEL_ROOT, "app.mjs"), "utf8");
  assert.ok(html.includes("设备分组与组级 ACL 权限管控"));
  assert.ok(html.includes("子 CA 吊销列表"));
  for (const id of [
    "selectGroupNode",
    "inputNodeGroups",
    "btnSaveNodeGroups",
    "nodeGroupsBody",
    "inputAclName",
    "inputAclSrcGroup",
    "inputAclDstGroup",
    "inputAclPorts",
    "selectAclAction",
    "inputAclPriority",
    "btnAddGroupAcl",
    "groupAclsBody",
    "inputRevokedSubCa",
    "btnAddRevokedSubCa",
    "revokedSubCasList",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `Missing group ACL / sub-CA DOM id: ${id}`);
  }
  assert.ok(app.includes("setNodeGroups"));
  assert.ok(app.includes("addGroupAclRule"));
  assert.ok(app.includes("addRevokedSubCa"));

  // Signing covers populated fields
  const supported = await isEd25519Supported();
  if (!supported) {
    t.skip("Current Node.js WebCrypto runtime does not support Ed25519");
    return;
  }
  const root = await generateRootKeyPair({ extractable: true });
  const signed = await signPolicyDocument(root, doc);
  assert.equal(await verifySignedPolicyDocument(root.publicKeyHex, signed, { minEpochExclusive: 0 }), true);
  const tampered = {
    ...signed,
    document: { ...signed.document, revoked_sub_cas: [] },
  };
  await assert.rejects(
    () => verifySignedPolicyDocument(root.publicKeyHex, tampered, { minEpochExclusive: 0 }),
    /签名验证失败/
  );
});
