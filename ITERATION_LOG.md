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


## 2026-12-28 — Public Repository & Tag `v0.0.1`

- Created public GitHub repository: `https://github.com/deancyl/veilmesh`
- Aligned versions to `0.0.1` across `Cargo.toml`, `Cargo.lock`, `apps/android/build.gradle.kts`, and `apps/ios/PacketTunnel/Info.plist`; removed 5 redundant Wave-1 sub-crate `Cargo.lock` files; added MIT `LICENSE` and updated `README.md`.
- Verified from detached ASCII staging directory:
  - Privacy regex scan: `PRIVACY_HITS=0`.
  - `cargo test --workspace`: 44/44 passed (exit 0).
  - `node --test apps/panel-web/tests/panel.test.mjs`: 9/9 passed (exit 0).
- Pushed `main` branch and annotated tag `v0.0.1` only (no GitHub Release created).


## 2026-12-28 — Waves A, B & C Completed (Full Production Hardening & CI/CD)

### Wave A (Core Runtime, Persistence & OpenWrt Coexistence)
- Wired live `DaemonRuntime` (TUN <-> ObfUDP v2 <-> TUN) with endpoint-hijack-proof NAT roaming, overlapping zero-drop rekey, and domestic multi-hop relay (`loop6_live_daemon_runtime_roaming_rekey_and_relay`).
- Added durable atomic persistence (`identity.json`, `config.json`, `policy.json`), `.corrupted` quarantine on invalid JSON, loopback `Origin` + `X-VeilMesh-Token` API hardening, and `openwrt` doctor report + `openclash-bypass-hook.sh`.

### Wave B (StealthTLS v2, Deadlock-Free Netstack, NAT PunchExecutor & Zero-Knowledge Rendezvous)
- `core-stealthtls`: cancel-safe `StealthStream::into_split()` (`OwnedReadHalf`/`OwnedWriteHalf`, zero `Mutex`), strict RFC 8446 `MAX_TLS_PLAINTEXT_LEN=16384` auto-chunking & oversized rejection, post-ServerHello middlebox CCS + encrypted mimicry flight (`KIND_HANDSHAKE_MIMIC=0x04`), Chrome 130+ ClientHello with valid FIPS 203 ML-KEM-768 `0x11EC` and Fisher-Yates extension permutation.
- `core-netstack`: split `StealthRecordReader`/`StealthRecordWriter` removing mux deadlock, non-blocking `try_send` + `MuxFrameKind::Reset` slow-stream isolation, IPv6 + extension-header inspection, loop-safe RFC 1035 FakeIP DNS responder, and bounded `smoltcp` `UserNetstack`.
- `core-nat` & `rendezvous-server`: real `PunchExecutor` (simultaneous UDP punch, symmetric predicted-port spray, relay-to-direct upgrade); cancel-safe `into_split()` rendezvous server with `same_channel` unregister guard, Ed25519 zero-knowledge `RegisterEndpoints` (±120s) & `PutPolicySnapshot` (`NetworkId`-bound), and default-off `--allow-mesh-relay=false` / `--enable-split-outbound=false`.

### Wave C (Mobile Wiring, Invite URI, CI/CD & Privacy Gate)
- `core-identity` & `apps/panel-web`: signed `veilmesh://join?...` invite URI support and OpenWrt doctor view.
- `core-ffi`, `apps/android`, `apps/ios`: embedded Tokio runtime, bounded mobile C-ABI (`set_tun_fd`, `set_protect_callback`, `set_packet_flow_callback`, `push_inbound_packet`, `apply_policy_json`, `set_join_uri`), Android `VpnService` & iOS `NEPacketTunnelProvider` wiring.
- `crates/node-daemon/tests/closed_loop_e2e.rs`: updated Loop 4 to split `StealthOutboundBridge::new(reader, writer)`, signed `RegisterEndpoints` & `PutPolicySnapshot`, and `enable_split_outbound: false`.
- Added `.github/workflows/ci.yml` (`test-rust`, `test-panel`, `build-openwrt`, `build-android`, `build-ios`, `privacy-gate`), `openwrt/build-openwrt-ipk.sh` (POSIX `/bin/sh` with `--dry-run`), and `scripts/privacy-scan.ps1`.

### Verification (`CARGO_TARGET_DIR=%LOCALAPPDATA%\veilmesh-target-ci`)
- `cargo test --workspace`: **83/83 passed** (0 failed, 0 ignored):
  - `veilmesh_ffi` (`core-ffi`): **7/7**
  - `core-identity`: **7/7**
  - `core-mesh` (`mesh_tests.rs`): **4/4**
  - `core-nat` (`nat_tests.rs`): **8/8**
  - `core-netstack`: **19/19**
  - `core-obfudp`: **7/7**
  - `core-stealthtls`: **6/6**
  - `core-tun`: **12/12**
  - `node-daemon` (lib unit): **5/5**
  - `node-daemon` (`closed_loop_e2e.rs`): **7/7**
  - `rendezvous-server` (`e2e_rendezvous.rs`): **1/1**
- `scripts/privacy-scan.ps1`: `PS_PARSE_ERRORS=0`, `PRIVACY_HITS=0` (exit 0).
- `openwrt/build-openwrt-ipk.sh`: `sh -n` exit 0, `--dry-run` exit 0.

## 2026-12-28 — Sync `v0.1.0` (Kernel Sandbox, LuCI JS, Routing Console & Client Panel)

- Extended `PolicyDocument` with backwards-compatible `subnet_routes` and `split_rules`; wired `DaemonRuntime` (`--tun-mode api-only|mock|auto`), `--client-dir` (`/client/`), `GET /api/doctor`, `GET /api/routes`, and `POST /api/client/join`.
- Added OpenWrt 23.05/24.10 & iStoreOS modern JS LuCI package (`openwrt/luci-app-veilmesh/`) and `--include-luci` `.ipk` packaging in `openwrt/build-openwrt-ipk.sh`.
- Upgraded Admin Console (`apps/panel-web/`, 11/11), added Client Panel (`apps/client-web/`, 5/5), added `-Mode admin|client` to `apps/desktop-win/run.ps1`, and documented `docs/CONSOLE_AND_CLIENTS_ARCHITECTURE.md`.
- Executed real WSL2 Linux `6.6.87.2` kernel sandbox tests (`test-nat-netem-topology.sh` `PASS=9 FAIL=0`, `test-nftables-openclash.sh` `PASS=15 FAIL=0`), Windows live daemon probe (`PASS=12 FAIL=0`), and recorded honest readiness in `docs/VERIFICATION_MATRIX.md`.
- Known non-blocking findings logged for next patch: `fib daddr type` vs `meta pkttype` on kernels without `CONFIG_NFT_FIB_IPV6`; loopback port spray flake in `nat_tests.rs` under parallel test threads (`--test-threads=1` passes 85/85).
- Bumped version to `0.1.0` for `main` sync and annotated tag `v0.1.0` (tag only, no GitHub Release).

## 2026-12-28 — Sync `v0.1.1` (OpenWrt/OpenClash/Tailscale Safety Fixes & SharedDataPlane)

- Fixed N1–N4 in `openwrt/` and `openwrt_fw4.rs`: split `nft` `family`/`table` args + IPv6 bypass chains + idempotent pre-`exit 0` custom hook installer; `iifname` masquerade guard (prevents hijacking CGNAT-overlapping Tailscale) + `meta pkttype` portability; removed `all.rp_filter=2` tightening; aligned `.ipk` / `veilmesh.init` paths to `/usr/libexec/veilmesh/` + packaged `panel-web`/`client-web` + UCI `enabled` & `service_triggers`.
- Fixed N5–N7 in `node-daemon`: unified `SharedDataPlane` across `DaemonState` and `DaemonRuntime`, implemented 3-tier `handle_tun_outbound` routing, persisted `join_root_pubkey_hex` trust root across restarts, and replaced hardcoded status flags with live `SessionTable`/`MeshRouter` telemetry.
- Added LuCI writable `set_exit_mode` / `set_routes` RPC controls via `ubus/rpcd`, and eliminated parallel loopback port-spray flake in `core-nat/tests/nat_tests.rs`.
- Added plain-Chinese `CHANGELOG.md`, bumped version to `0.1.1`, and verified `cargo test --workspace` (88/88 default parallel), WSL2 `test-nftables-openclash.sh` (`PASS=22 FAIL=0`), `panel-web` (11/11), `client-web` (5/5), and `privacy-scan.ps1` (`PRIVACY_HITS=0`).
- Synced `main` and annotated tag `v0.1.1` only (no GitHub Release).

## 2026-12-28 — Live iStoreOS 24.10.8 Deployment & Cross-Host ObfUDP Handshake

- **Core crates & live peer data plane**:
  - Added `Ipv4Cidr` (`CGNAT`, `VEILMESH_DEFAULT = 10.196.0.0/16`) & `VirtualAddrs::derive_in_cidr` in `core-identity` to avoid colliding with `tailscale0` `table 52` (`100.123.203.63`).
  - Added `SessionTable::set_config` in `core-obfudp` and fixed dynamic `POST /api/client/join` config refresh in `node-daemon`.
  - Moved `libloading` to Windows target deps in `core-tun/Cargo.toml`, fixed Linux musl `SO_MARK` compile error via `libc::setsockopt` in `core-tun/src/socket.rs`, fixed Win/Linux adapter route plans (no Wintun self-loop, no gateway-less Linux routes), and added `apply_{windows,linux}_adapter_config`.
  - Wired live `--peer`, `--mesh-cidr-v4`, `--exit-peer`, persistent `x25519_pubkey_hex`, `ObfUDP v2` Noise_IK `H1`/`H2` handshake + 3s initiate / 15s keepalive ticks, and synchronous `sessions`/`ip_to_node`/`router` registration on both sides.
  - Parameterized `openwrt/veilmesh-fw4.sh`, `openwrt_fw4.rs`, `openwrt/veilmesh.init` (launches daemon first, polls `/sys/class/net/$tun` up to 5s, then applies fw4 & `--install-hook`), and `luci.veilmesh` for `10.196.0.0/16`.
- **WSL2 Debian 13 musl static build & `.ipk` packaging**:
  - Built static `veilmesh-daemon` (`2.2M`), `veilmesh-rendezvous` (`1.7M`), `veilmesh_0.1.1_x86_64.ipk` (`1.1M`), and `luci-app-veilmesh_0.1.1_all.ipk` (`12K`).
  - Verified `cargo test --workspace` **93/93 passed** (default parallel), `panel-web` **11/11**, `client-web` **5/5**, WSL2 `test-nftables-openclash.sh` **PASS=22 FAIL=0**, `test-nat-netem-topology.sh` **PASS=9 FAIL=0**.
- **Live `iStoreOS 24.10.8` deployment & cross-host handshake**:
  - Backed up router configs/rules before deployment, installed both `.ipk` packages with independent `network.veilmesh` & `firewall.veilmesh_zone`, verified `vm0` (`10.196.216.98/16`), `tun_active=true`, `ubus call luci.veilmesh status`, `all.rp_filter=0`, `vm0.rp_filter=2`, `meta mark 0x564d return` atop `openclash_output` & `openclash_mangle_output`, and zero regression to OpenClash/Tailscale/EasyTier/`br-lan`.
  - Verified live cross-host Windows (`--tun-mode mock`, non-admin) ↔ `iStoreOS 24.10.8` (`--tun-mode auto`) `ObfUDP v2` Noise_IK handshake in **21ms** (`active_sessions=1` on both ends).
- **Remaining unverified**: elevated Windows Wintun `ping 10.196.216.98` & OpenWrt exit traffic, `veilmesh-fw4.sh` startup exit warning on router (`nft -c -f -` passes on dry-run), overseas VPS live testing, and real Android/iOS devices.

## 2026-12-28 — Live Overseas VPS Deployment (`veilmesh-rendezvous`) & Cross-Border StealthTLS v2

- **Independent coexistence deployment on overseas `Ubuntu 18.04.5 LTS` / `Linux 4.14.129 x86_64` VPS**:
  - Deployed static `veilmesh-rendezvous-x86_64-unknown-linux-musl` as isolated hardened systemd unit `veilmesh-rendezvous.service` on free TCP `8443` (`--fallback` real Microsoft Akamai IP `:443`, `--allow-mesh-relay=false`, `--enable-split-outbound=false`, persistent random key stored in root-only `/etc/veilmesh-rendezvous/env`).
  - Zero impact on co-located `easytier-core` (374d uptime), `caddy` (`80/443`, 454d uptime), and `v2ray` (454d uptime).
- **Live cross-border verification (from Windows)**:
  - Direct active-probe fallback (`curl --noproxy '*' --resolve www.microsoft.com:8443:<VPS_IP>`): returned genuine `HTTP/1.1 200 OK` / `Server: AkamaiGHost`.
  - Added env-driven `#[ignore]` test `live_vps_stealthtls_handshake_and_zero_knowledge_roundtrip` to `crates/rendezvous-server/tests/e2e_rendezvous.rs` (zero hardcoded IP/keys): **`LIVE_VPS_OK tcp_ms=3 stealthtls_hs_ms=668 register_rtt_ms=499`** (Ed25519 `RegisterEndpoints`, `PutPolicySnapshot`, `GetPolicySnapshot`, `RelayDisabled`).
- **Remaining**: Wire `DualPortReflector` + `node-daemon` rendezvous client (`InviteUri` StealthTLS pubkey/SNI), retest elevated Wintun `ICMP Echo Reply` & OpenWrt exit traffic, and Android/iOS real devices.

## 2026-12-28 — Phase 1+2 Full Auto-Punch Closed Loop (`InviteUri` StealthTLS + `DualPortReflector` + `WindowsExitRouteGuard` + `table inet veilmesh` Fix)

- **Code completed & verified by `verifier` (`cargo test --workspace`: 102/102 passed, 1 ignored; `panel-web` 12/12; `client-web` 6/6; WSL2 `test-nftables-openclash.sh` 22/22, `test-nat-netem-topology.sh` 9/9)**:
  - `core-identity` + `panel-web` + `client-web`: added optional `spk`, `sni`, `nk` (true zero-knowledge network key) to `InviteUri` with v1 canonical byte compatibility + `network_bucket_id()`.
  - `core-nat` + `rendezvous-server`: fixed port-rewriting Cone NAT classification (`PortRestricted`), mounted `DualPortReflector` (`--reflector-ports 3478,3479`), fixed `PunchSync` sender spoofing, added bucket-isolated `ListNetworkPeers`.
  - `openwrt/veilmesh-fw4.sh` + `openwrt/veilmesh.init` + `core-tun`: fixed BusyBox `mktemp` suffix error via `nft -f -`, wired UCI `join_uri` & stderr logging in `veilmesh.init`, added `WindowsExitRouteGuard` (`GetBestRoute`, on-link skip, `0.0.0.0/1`+`128.0.0.0/1`, symmetric teardown) + `stop.ps1` stale-route cleanup.
  - `node-daemon`: wired `rendezvous_client.rs` (using `create_marked_tcp_socket` for OpenWrt `SO_MARK` bypass), single-reader `udp_sock` demux (STUN / `VMP1` / ObfUDP), `known_peers` across `H1`/`initiate`/`send_active_keepalives`, and `auto_discovery_rendezvous_punch_and_bidirectional_ipv4` E2E test.
- **Live dual-hardware verification (zero `--peer`, zero regression on OpenWrt & VPS co-located services)**:
  - Overseas VPS (`Ubuntu 18.04 x86_64`, `easytier-core`/`caddy`/`v2ray` untouched): upgraded `veilmesh-rendezvous` with `--reflector-ports 3478,3479`; verified external UDP `3478` & `3479` STUN replies (`68` bytes `0x0101`).
  - `iStoreOS 24.10.8`: upgraded `.ipk` to rebuilt `v0.1.2`, verified `nft list table inet veilmesh` loaded cleanly (TCP MSS `rt mtu` + `iifname "vm0"` v4/v6 masquerade, zero errors), `vm0` (`10.196.42.139/16`), OpenClash/Tailscale/EasyTier untouched.
  - Live **zero-`--peer`** Windows (`--tun-mode mock`) ↔ VPS `8443`/`3478`/`3479` ↔ `iStoreOS 24.10.8` (`--tun-mode auto`): both classified `PortRestricted`, both confirmed `VMP1` punch (both LAN and public mapped endpoints), both established `ObfUDP v2` Noise_IK (`active_sessions=1` on both ends) in ~6 seconds.
- **Remaining**: elevated Windows Wintun `ICMP Echo Reply` + `--apply-exit-routes` internet egress check, policy mailbox sync & `split-outbound` wiring (Phase 3), and `core-ffi` real mobile runtime (Phase 4).

## 2026-12-29 — `v0.1.3` (CI 7/7 Root Fix, Heuristic Anti-Flap Multi-Path, Competing-TUN Detection & Plain-Chinese UX)

- **Root-fixed GitHub Actions CI (`ubuntu-latest` `SO_MARK` `EPERM` + workflow completeness)**:
  - `crates/core-tun/src/socket.rs`: unmarked loopback tests remain strict; unprivileged Linux `EPERM`/`CAP_NET_ADMIN` handled gracefully (verified under WSL2 `su -s /bin/sh nobody`: 16/16 passed; root: 2/2 passed).
  - `.github/workflows/ci.yml`: added per-ref `concurrency` (`cancel-in-progress: false`), `client-web` tests, `rendezvous-server` musl builds (`x86_64` & `aarch64`), safe `PKG_VER`, and `--include-luci`.
- **Root-fixed live test findings (10s flapping, 500ms WAN detour, competing `198.18.0.x` proxy TUN)**:
  - `crates/core-tun/src/windows_wintun.rs`: added `detect_competing_tun_proxy()` (`198.18.0.0/15`, `100.64.0.0/10`) and `GetIpForwardTable` physical-gateway fallback.
  - `crates/node-daemon/src/rendezvous_client.rs` & `runtime.rs`: multi-NIC `collect_local_lan_addrs()` prioritizing physical RFC1918 LAN, `EndpointSelector` heuristic fitness + 60s skip + `>=150` hysteresis margin, and dynamic `add_bypass_ip(v4)`.
  - `crates/node-daemon/src/{api.rs, state.rs}`: added real `POST /api/client/exit` and honest `/api/status` diagnostics (`rendezvous_connected`, `exit_routes_active`, `competing_tun_detected`, `active_peer_endpoints`).
- **Plain-Chinese UX across all platforms**:
  - `apps/panel-web`: 3-step guided wizard, folded advanced crypto `<details>`, auto-generated random `nk`, plain-Chinese confirmations.
  - `apps/client-web` & `apps/desktop-win/run.ps1`: wired real `POST /api/client/exit`, live invite URI preview, competing-TUN alert banner, `-TunMode auto` & pre-flight admin/TUN checks.
  - `openwrt/luci-app-veilmesh`: added `mesh_cidr_v4` & `reflector_ports`, tiered honest status, plain-Chinese guidance across all 4 views; localized Android `MainActivity.kt` & iOS `VeilMeshApp.swift`; added read-only `scripts/vps-doctor.sh`.
- **Verification**: `cargo test --workspace` **106/106 passed** (1 ignored); `panel-web` **12/12**; `client-web` **9/9**; WSL2 `test-nftables-openclash.sh` **22/22**; `privacy-scan.ps1` **PRIVACY_HITS=0**.

## 2026-12-29 — `v0.1.4` Pre-Release (First GitHub Release + CI Green Verification)

- Anchored `.gitignore` (`/target/`, `/config/`, `/data/`, `/logs/`) so `openwrt/luci-app-veilmesh/root/etc/config/veilmesh` is tracked for `--include-luci` CI packaging while local `/config/keys/` stays strictly gitignored.
- Added unprivileged Linux `SO_MARK` fallback helper in `crates/node-daemon/tests/closed_loop_e2e.rs` and silenced non-Windows `dead_code` warnings in `crates/core-tun/src/windows_wintun.rs`.
- Verified GitHub Actions Run `52334668648` (`main@7af23be`) passing `ubuntu-latest`, `windows-latest`, `Build OpenWrt Static musl & IPK` (daemon + rendezvous + LuCI IPK), `Android arm64-v8a`, `Panel & Client Web Tests`, and `Privacy Gate`.
- Bumped workspace & mobile metadata to `0.1.4`, updated plain-Chinese + technical `CHANGELOG.md`, built clean `v0.1.4` release artifacts with `SHA256SUMS.txt`, synced sanitized staging repo (`PRIVACY_HITS=0`), pushed `main` + tag `v0.1.4`, and published GitHub Release `v0.1.4`.
