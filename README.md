# VeilMesh

Clean-room, decentralized, censorship-resistant Mesh VPN written in Rust.

**Current version:** `v0.0.1` (Phase 0–4 architecture & automated 5-loop E2E complete)

## Design Goals

1. **Decentralized Mesh**: No central control plane or user accounts. An overseas node serves only as an encrypted rendezvous beacon (`--allow-mesh-relay=false` by default).
2. **Domestic Management Panel**: Supports Mesh-internal deployment first, plus Zero-Knowledge public hosting (pure WebCrypto client-side BLAKE3-256 + Ed25519 signing and AES-256-GCM snapshot encryption).
3. **OpenWrt Exit Node & OpenClash/PassWall Interop**: Decrypted exit traffic enters OpenWrt's normal LAN/FORWARD pipeline so OpenClash / PassWall / HomeProxy transparently handle overseas traffic, while daemon outbound sockets set `SO_MARK` (`0x564D` by default) to bypass policy routing and prevent loops.
4. **Censorship Resistance**: Dual data plane separating domestic L3 `ObfUDP` (Noise-IK-style handshake + PSK-derived dynamic headers + junk init packets + random padding) from cross-border L4/L5 `StealthTLS` (pure-Rust Chrome-like TLS 1.3 ClientHello + REALITY-style auth & transparent fallback + AnyTLS-style initial record padding).
5. **Cross-Platform**: Windows, Linux/OpenWrt (`x86_64` / `ARM64` priority), Android (`VpnService` + JNI), and iOS (`NEPacketTunnelProvider` skeleton + `UniFFI`/C-ABI static library with bounded memory pools).

## Architecture Overview

```text
Overseas Rendezvous Node (TCP:443 StealthTLS)
  - Blind E2EE endpoint registry, PunchSync, monotonic epoch policy mailbox
  - Default --allow-mesh-relay=false (active probes splice transparently to fallback site)

Domestic Mesh (IPv6 Direct / ObfUDP + Domestic Multi-Hop Relay)
  - OpenWrt Exit Gateway: fw4 (nftables) table inet veilmesh + SO_MARK (0x564D) loop bypass
  - Clients: Windows / Linux / Android / iOS (deterministic 100.64.0.0/10 + fd00::/8)
  - Management Panel (apps/panel-web): Mesh-internal HTTP or Zero-Knowledge WebCrypto mode
```

## Repository Layout

### Rust Workspace Crates (10 Crates)

- `crates/core-identity`: Ed25519/X25519 identities, deterministic dual-stack IP derivation, signed `PolicyDocument` with monotonic epoch anti-rollback, `ExitMode` (`openwrt_passthrough` / `builtin_split`).
- `crates/core-obfudp`: Domestic P2P Noise-IK-style 2-message handshake, PSK-derived randomized magic headers, junk init packets, ChaCha20-Poly1305 AEAD framing with random padding, and 64-bit sliding anti-replay window.
- `crates/core-stealthtls`: Pure-Rust Chrome 130+-style TLS 1.3 `ClientHello`/`ServerHello` framer with GREASE, REALITY-style time-windowed `SessionID` auth with replay cache, transparent fallback TCP splice, and AnyTLS-style initial record fragmentation/padding.
- `crates/core-nat`: IPv6 global-address priority probe, RFC 5389/5780 STUN codec & NAT classifier, decoupled `DualPortReflector`, and graded hole-punching state machine.
- `crates/core-mesh`: Ed25519 + monotonic epoch policy gossip sync, Dijkstra SPF latency-weighted domestic multi-hop routing (excluding overseas rendezvous by default), and exit/subnet route resolver.
- `crates/core-netstack`: Bounded LRU `FakeIpPool` (`198.18.0.0/15`), domain/CIDR `SplitRuleSet`, minimal IPv4 packet inspector, and L4 multiplexed `StealthOutboundBridge`.
- `crates/core-tun`: Cross-platform `TunDevice` trait, `TunConfig` (`so_mark` support), deterministic `mock_tun_pair()`, and `#[cfg]`-guarded OS adapter stubs.
- `crates/core-ffi`: Handle-registry C-ABI (`veilmesh_ffi`) + `include/veilmesh.h` with bounded packet pools targeting `<20 MiB` RSS on iOS.
- `crates/rendezvous-server`: Minimal overseas rendezvous server over `StealthTLS`.
- `crates/node-daemon`: Pure-Tokio HTTP/1.1 API (`/api/health`, `/api/status`, `GET/POST /api/policy`), canonical-jailed static hosting for `apps/panel-web`, OpenWrt `fw4` ruleset generator, and 5-loop E2E test suite (`tests/closed_loop_e2e.rs`).

### Apps & Platform Scripts

- `apps/panel-web`: Zero-build Simplified Chinese WebUI (`index.html`, `styles.css`, `app.mjs`, `crypto.mjs`) + Node.js unit tests (`tests/panel.test.mjs`).
- `apps/desktop-win`: Pure-ASCII `run-gui.vbs` launcher, `run.ps1` (`/api/health` probe + isolated browser profile), and `stop.ps1`.
- `apps/android`: Kotlin `VpnService` + JNI skeleton and `scripts/build-android-rust.ps1`.
- `apps/ios`: SwiftUI + `NEPacketTunnelProvider` skeleton, bridging header, memory budget notes, and `scripts/build-xcframework.sh`.
- `openwrt`: `veilmesh.init` (`procd`), `veilmesh-fw4.sh` (`nftables` + `--dry-run`), and `build-openwrt-musl.sh`.

## Build & Verification

```bash
# Rust workspace (10 crates including 5-loop closed_loop_e2e.rs)
cargo test --workspace

# Management panel WebCrypto / BLAKE3 / PolicyDocument tests
node --test apps/panel-web/tests/panel.test.mjs
```

> **Note (Windows non-ASCII paths):** If your local MinGW linker does not support non-ASCII paths, set `CARGO_TARGET_DIR` to a pure-ASCII directory before running `cargo test --workspace`.

## Status & Roadmap (`v0.0.1`)

- **Verified (automated):** 10/10 Rust crates (`44/44` tests including 5-loop loopback E2E covering P2P reflector + `ObfUDP`, symmetric NAT4 domestic OpenWrt relay, panel API + signed policy switch + `409` anti-rollback + `fw4` ruleset check, FakeIP/split-rule + `StealthTLS` mux + active-probe transparent fallback, and `core-ffi`/`MockTun` parity) and `panel-web` (`9/9` tests).
- **Pending external/hardware environments:** OpenWrt `musl` router deployment test, Android APK compilation with configured NDK, and iOS `NEPacketTunnelProvider` signing with an Apple Developer account.

## Documentation

- [Wire Protocol Specification v1](docs/wire-protocol-v1.md)
- [Iteration Log](ITERATION_LOG.md)

## License

[MIT](LICENSE)
