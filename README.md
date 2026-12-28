# VeilMesh

Clean-room, decentralized, censorship-resistant Mesh VPN written in Rust.

**Current version:** `v0.1.1` (OpenWrt/OpenClash/Tailscale coexistence safety fixes, unified live `SharedDataPlane`, LuCI writable routing control, `ObfUDP v2`, `StealthTLS v2`, `smoltcp` netstack, CI/CD, and WSL2 Linux 6.6 kernel sandbox verification)

## Design Goals

1. **Decentralized Mesh**: No central control plane or user accounts. An overseas node serves only as an encrypted rendezvous beacon (`--allow-mesh-relay=false` and `--enable-split-outbound=false` by default).
2. **Domestic Management Console & Client Panels**: Supports Mesh-internal deployment and Zero-Knowledge public hosting (pure WebCrypto client-side BLAKE3-256 + Ed25519 signing and AES-256-GCM snapshot encryption), plus a dedicated minimal end-user client panel (`apps/client-web/`) and OpenWrt/iStoreOS LuCI JS app.
3. **OpenWrt Exit Node & OpenClash/PassWall Interop**: Decrypted exit traffic enters OpenWrt's normal LAN/FORWARD pipeline so OpenClash / PassWall / HomeProxy transparently handle overseas traffic, while daemon outbound sockets set `SO_MARK` (`0x564D` by default) and inject OpenClash custom hook bypass rules to prevent loops.
4. **Censorship Resistance**: Dual data plane separating domestic L3 `ObfUDP v2` (Noise-IK-style handshake + 4B `receiver_index` + dynamic headers + junk init packets + random padding) from cross-border L4/L5 `StealthTLS v2` (pure-Rust Chrome 130+ TLS 1.3 ClientHello with valid FIPS 203 `X25519MLKEM768` + extension permutation + post-ServerHello mimicry flight + REALITY-style transparent fallback + AnyTLS-style initial record padding).
5. **Cross-Platform**: Windows, Linux/OpenWrt (`x86_64` / `ARM64` priority), Android (`VpnService` + JNI), and iOS (`NEPacketTunnelProvider` skeleton + C-ABI static library with bounded `<20 MiB` RSS packet pools).

## Repository Layout

### Rust Workspace Crates (10 Crates)

- `crates/core-identity`: Ed25519/X25519 identities, deterministic dual-stack IP derivation (`100.64.0.0/10` + `fd00::/8`), `PolicyDocument` (monotonic epoch anti-rollback, `ExitMode`, `subnet_routes`, `split_rules`), and Ed25519-signed `veilmesh://join?...` `InviteUri`.
- `crates/core-obfudp`: Domestic P2P `ObfUDP v2` (4B `receiver_index` + 16B header AAD), O(1) `SessionTable`, authenticated-only NAT roaming, zero-drop overlapping rekey, and `FrameType::RelayForward` domestic multi-hop relay.
- `crates/core-stealthtls`: `StealthTLS v2` with cancel-safe `into_split()`, strict RFC 8446 `<= 16384B` fragmentation, post-ServerHello TLS 1.3 mimicry flight, valid FIPS 203 `X25519MLKEM768`, extension permutation, and transparent active-probe fallback.
- `crates/core-nat`: IPv6 priority probe, RFC 5389/5780 STUN codec & NAT classifier, decoupled `DualPortReflector`, graded hole-punching state machine, and real `PunchExecutor` with background relay-to-direct upgrade.
- `crates/core-mesh`: Ed25519 + monotonic epoch gossip sync, Dijkstra SPF latency-weighted domestic multi-hop routing with live `LinkStats` (excluding `OverseasRendezvous` by default), and exit/subnet route resolver.
- `crates/core-netstack`: Split-duplex deadlock-free & HoL-isolated `StealthOutboundBridge`, bounded LRU `FakeIpPool` (`198.18.0.0/15`), IPv4/IPv6 inspection, RFC 1035 FakeIP DNS responder, and `smoltcp` `UserNetstack`.
- `crates/core-tun`: `TunDevice` trait, `MockTun` / `mock_tun_pair()`, `libloading` Windows `wintun.dll` loader, Linux `/dev/net/tun` (`IFF_TUN | IFF_NO_PI` + `AsyncFd`), and `SO_MARK` socket helpers.
- `crates/core-ffi`: Embedded lightweight Tokio runtime, handle-registry C-ABI (`veilmesh_ffi`) + `include/veilmesh.h` + Android JNI skeleton with bounded packet pools (`<20 MiB` target / `50 MiB` iOS Jetsam).
- `crates/rendezvous-server`: Cancel-safe split-duplex `StealthTLS` server, Ed25519 zero-knowledge registration & policy-mailbox auth, `--allow-mesh-relay=false` and `--enable-split-outbound=false` defaults.
- `crates/node-daemon`: Live `DaemonRuntime`, `--tun-mode` (`api-only|mock|auto`), `--data-dir` atomic persistence with `.corrupted` quarantine, `--doctor-openwrt`, strict same-origin/token API (`/api/health`, `/api/status`, `/api/policy`, `/api/routes`, `/api/doctor`, `/api/client/join`), canonical-jailed static serving for `/` (`panel-web`) and `/client/` (`client-web`), and 8-loop E2E tests (`tests/closed_loop_e2e.rs`).

### Consoles, Client Apps, OpenWrt & Sandbox

- `apps/panel-web`: Admin Routing Console (zero-build Simplified Chinese WebUI: `subnet_routes`/`split_rules` CRUD, `InviteUri`, OpenWrt 7-check doctor view, pure-JS BLAKE3-256 + WebCrypto Ed25519/AES-256-GCM).
- `apps/client-web`: Minimal end-user Client Panel (`veilmesh://join?...` onboarding, dual-stack/TUN/RTT status, exit selector, honest verification badges).
- `apps/desktop-win`: Pure-ASCII `run-gui.vbs`, `run.ps1 -Mode admin|client` (`/api/health` probe + isolated browser profile), and `stop.ps1`.
- `apps/android`: Kotlin `VpnService` (`protect` + `detachFd` + default exit routes/DNS) + JNI skeleton + `scripts/build-android-rust.ps1`.
- `apps/ios`: SwiftUI + `NEPacketTunnelProvider` (`packetFlow` read/write pump + `<20 MiB` RSS monitor) + `scripts/build-xcframework.sh`.
- `openwrt`: `luci-app-veilmesh/` (OpenWrt 23.05/24.10 & iStoreOS modern JS LuCI UI), `veilmesh.init`, `veilmesh-fw4.sh`, `openclash-bypass-hook.sh`, `build-openwrt-musl.sh`, and `build-openwrt-ipk.sh --include-luci`.
- `sandbox`: Real WSL2 Linux 6.6 `ip netns` + `nftables` + OpenClash coexistence test, dual-NAT + `tc netem` topology test, and Windows live `veilmesh-daemon.exe` HTTP probe.
- `.github/workflows/ci.yml`: Automated Ubuntu/Windows Rust tests, Panel/Client tests, OpenWrt `musl`/`.ipk`, Android NDK arm64, macOS unsigned iOS `.xcframework`, and privacy gate.

## Build & Verification

```bash
# Rust workspace (10 crates, default parallel threads)
cargo test --workspace

# Web UI tests
node --test apps/panel-web/tests/panel.test.mjs
node --test apps/client-web/tests/client.test.mjs

# Real kernel/OS sandbox tests (requires WSL2 Debian / Windows PowerShell)
wsl -d Debian -- sh sandbox/test-nat-netem-topology.sh
wsl -d Debian -- sh sandbox/test-nftables-openclash.sh
pwsh -File sandbox/test-windows-daemon-live.ps1
```

## Verification Status (`v0.1.1`)

See [VERIFICATION_MATRIX.md](docs/VERIFICATION_MATRIX.md) for strict classification:

- **Sandbox / Automated Verified:**
  - Rust workspace (`10` crates, default parallel threads): `88/88` passed (including `closed_loop_e2e.rs` `11/11`)
  - Web panels: `panel-web` `11/11`, `client-web` `5/5`
  - WSL2 Linux `6.6.87.2` dual-NAT + `tc netem` + `fwmark` + `/dev/net/tun`: `PASS=9 FAIL=0`
  - WSL2 Linux `6.6.87.2` `nftables` + OpenClash/Tailscale coexistence (unmodified scripts): `PASS=22 FAIL=0`
  - Windows live `veilmesh-daemon.exe` HTTP/security probe: `PASS=12 FAIL=0`
  - Privacy scan (`scripts/privacy-scan.ps1`): `PRIVACY_HITS=0`
- **Experimental / Pending Hardware (NOT marked production-ready):**
  - Physical OpenWrt / iStoreOS router (`musl` binary + LuCI runtime + real OpenClash traffic)
  - Windows Administrator real `wintun.dll` forwarding
  - Real cross-border VPS / GFW packet capture & JA4 inspection
  - Android NDK APK device test & Apple-signed iOS `NEPacketTunnelProvider` device test

## Documentation

- [Changelog (Plain Chinese)](CHANGELOG.md)
- [Verification Matrix](docs/VERIFICATION_MATRIX.md)
- [Console & Clients Architecture](docs/CONSOLE_AND_CLIENTS_ARCHITECTURE.md)
- [Wire Protocol Specification v1](docs/wire-protocol-v1.md)
- [Iteration Log](ITERATION_LOG.md)

## License

[MIT](LICENSE)
