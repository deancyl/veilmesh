# VeilMesh Iteration Log

## 2026-12-28 — Phase 0 & Phase 1 Completed

- Initialized isolated Rust workspace at `tools/veilmesh/` (clean-room implementation, audited crypto/runtime primitives only).
- Froze v1 wire protocol specification at `docs/wire-protocol-v1.md` (including OpenWrt `fw4` + OpenClash/PassWall `SO_MARK` coexistence design).
- Implemented 4 workspace crates:
  - `crates/core-identity`: Ed25519 root/node identities, static X25519 keys, deterministic dual-stack IPv4 (`100.64.0.0/10`) + IPv6 (`fd00::/8`) derivation, signed `PolicyDocument` with monotonic epoch anti-rollback, revocation, and `ExitMode` (`openwrt_passthrough` / `builtin_split`).
  - `crates/core-obfudp`: PSK-derived randomized magic headers (guaranteed distinct and non-WireGuard), junk init packets, 2-message mutually authenticated Noise-IK-style handshake, ChaCha20-Poly1305 transport framing with random padding, and 64-bit sliding anti-replay window.
  - `crates/core-stealthtls`: Pure-Rust Chrome-like TLS 1.3 `ClientHello`/`ServerHello` framer with GREASE, REALITY-style time-windowed `SessionID` auth with replay cache, bounded peek + transparent fallback TCP splice to real target site, and AnyTLS-style initial record fragmentation/padding.
  - `crates/rendezvous-server`: Minimal overseas rendezvous server over `StealthTLS` with `FrameBuffer` incremental reassembly (handles AnyTLS-fragmented chunks), blind endpoint registry, live `PunchSync`, monotonic E2EE policy snapshot mailbox, and `--allow-mesh-relay=false` guard.
- Verification:
  - `cargo test --workspace` (with ASCII `CARGO_TARGET_DIR=%LOCALAPPDATA%\veilmesh-target` because local `TDM-GCC-64` linker does not handle non-ASCII workspace paths): **8/8 passed** (0 failed).
  - `cargo clippy` skipped: `cargo-clippy.exe` is not installed on `stable-x86_64-pc-windows-gnu`.
  - Noted fix: `StealthStream::send_close()` now calls `tcp.shutdown()` to send a clean FIN and avoid Windows TCP RST on unread trailing padding; `rendezvous-server` uses `FrameBuffer` to reassemble AnyTLS-fragmented frames.

## 2026-12-28 — Wave 2 Integration, OpenWrt Support & Closed-Loop E2E Completed

- Unified all 10 crates into `tools/veilmesh/Cargo.toml` (`[workspace.members]`):
  `core-identity`, `core-obfudp`, `core-stealthtls`, `core-nat`, `core-mesh`, `core-netstack`, `core-tun`, `core-ffi`, `rendezvous-server`, and `node-daemon`.
- Removed temporary standalone `[workspace]` blocks from Wave 1 crates (`core-nat`, `core-mesh`, `core-netstack`, `core-tun`, `core-ffi`) and aligned dependencies to `workspace = true`.
- Built `crates/node-daemon/` (`veilmesh-daemon` binary + `node_daemon` lib):
  - `src/config.rs`: `clap` CLI (`--listen-udp`, `--api-listen` default `127.0.0.1:18920`, `--panel-dir`, `--exit-mode`, `--so-mark` default `0x564D`, `--dry-run-fw4`, `--root-pubkey-hex`).
  - `src/state.rs`: Wires `core-identity`, `core-mesh`, `core-nat`, `core-netstack`, `core-obfudp`, `core-stealthtls`, `core-tun`; verifies Ed25519 + strict monotonic `epoch` anti-rollback on policy updates.
  - `src/api.rs`: Pure-Tokio HTTP/1.1 API server (`GET /api/health`, `GET /api/status`, `GET/POST /api/policy` returning `400`/`409` on invalid sig or stale epoch, static `apps/panel-web` serving with canonical path traversal jail).
  - `src/openwrt_fw4.rs`: Atomic OpenWrt `fw4` (`nftables`) ruleset generator (`table inet veilmesh`, `SO_MARK` OpenClash/PassWall/HomeProxy bypass, `masquerade`, TCP MSS clamp `rt mtu`, atomic `delete table inet veilmesh` teardown).
- Built `openwrt/` deployment & build helpers:
  - `openwrt/veilmesh.init` (`/etc/init.d/veilmesh` procd init script).
  - `openwrt/veilmesh-fw4.sh` (POSIX `/bin/sh` helper with `--dry-run`).
  - `openwrt/build-openwrt-musl.sh` (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl` static release build script).
- Built full closed-loop integration test `crates/node-daemon/tests/closed_loop_e2e.rs` covering all 5 loops automatically on Windows loopback (domestic P2P reflector + ObfUDP replay protection; symmetric NAT4 -> domestic OpenWrt multi-hop relay excluding overseas rendezvous; Panel API + signed policy switch + rollback `409` + `fw4` ruleset validation; cross-border split-routing + `StealthOutboundBridge` over `StealthStream` + concurrent active-probe transparent fallback; `core-ffi` C-ABI lifecycle + `MockTun` dual-stack transfer).
- Verification (with `CARGO_TARGET_DIR=%LOCALAPPDATA%\veilmesh-target-unified`):
  - `cargo test --workspace`: **44/44 passed** (0 failed, 0 ignored) across all 10 crates:
    - `core-ffi` (`veilmesh_ffi`): **3/3**
    - `core-identity`: **2/2**
    - `core-mesh`: **3/3**
    - `core-nat`: **5/5**
    - `core-netstack`: **12/12**
    - `core-obfudp`: **3/3**
    - `core-stealthtls`: **2/2**
    - `core-tun`: **8/8**
    - `node-daemon` (`closed_loop_e2e.rs`): **5/5**
    - `rendezvous-server` (`e2e_rendezvous.rs`): **1/1**
  - `node --test apps/panel-web/tests/panel.test.mjs`: **9/9 passed** (0 failed).

