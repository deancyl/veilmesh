# VeilMesh Wire Protocol Specification v1

Status: **Frozen for Phase 1**

## 1. Identity & Deterministic Dual-Stack Addressing

- **Network Root (`RootKeyPair`)**: Ed25519 keypair held offline (or in administrator browser WebCrypto for Phase 2+ panel). Defines the trust anchor for `PolicyDocument` signatures.
- **Node Identity (`NodeKeyPair`)**:
  - Ed25519 signing/identity keypair (`node_id` = 32-byte Ed25519 public key).
  - X25519 static Diffie-Hellman keypair (used for Noise-IK handshake and `StealthTLS` authentication).
- **Network ID**: 32-byte `BLAKE3(domain_sep || root_pubkey)`.
- **Deterministic Virtual IP Derivation**:
  - Input: `digest = BLAKE3("veilmesh-ip-v1" || network_id || node_id)`.
  - **IPv4 (`100.64.0.0/10`)**:
    - Takes `digest[0..3]` masked into 22 host bits under `100.64.0.0/10`.
    - Avoids `.0` and `.255` in the last octet (forces `.1`..`.254`) so gateway/broadcast heuristics never conflict.
  - **IPv6 (`fd00::/8`)**:
    - Fixed prefix `fd` + `network_id[0..5]` (40-bit global ID) + `digest[4..14]` (16-bit subnet + 64-bit interface ID).

## 2. Signed `PolicyDocument` (Epoch Anti-Rollback)

Canonical JSON serialization (deterministic field order, UTF-8 without BOM) signed with Ed25519 over `BLAKE3("veilmesh-policy-v1" || canonical_bytes)`:

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `network_id` | hex[32] | Target Mesh network ID |
| `epoch` | `u64` | Strictly monotonically increasing version; nodes reject `epoch <= local_epoch` |
| `issued_at` | `u64` | Unix timestamp (seconds) |
| `nodes` | `Vec<NodeEntry>` | Authorized nodes (`node_id`, `x25519_pub`, `name`, `roles`) |
| `revoked_nodes` | `Vec<hex[32]>` | Revoked node IDs; immediately evicted on policy sync |
| `exit_policy` | `ExitPolicy` | `default_exit_node`, `per_node_exit` map, `exit_mode` (`openwrt_passthrough` \| `builtin_split`) |
| `dns_policy` | `DnsPolicy` | Optional upstream DNS handoff (e.g., OpenWrt local `dnsmasq`/OpenClash DNS) |

## 3. Domestic P2P Plane: `ObfUDP`

Purpose: Low-latency, zero TCP-over-TCP L3 Mesh transport inside domestic networks (IPv6 direct first, then Cone/Sym UDP hole-punching, then domestic multi-hop relay).

### 3.1 PSK-Derived Obfuscation Parameters (`ObfConfig`)

Derived via `BLAKE3(network_psk || label)` — never matches WireGuard's `0x01..0x04` fixed headers:
- `H1: [u8; 4]` — Handshake Initiation magic header
- `H2: [u8; 4]` — Handshake Response magic header
- `H3: [u8; 4]` — Encrypted Transport Data magic header
- `H4: [u8; 4]` — Cookie / Retry (reserved)
- `junk_count`, `junk_min`, `junk_max` — Random high-entropy junk packets prepended before `H1`
- `pad_min`, `pad_max` — Per-packet random trailing padding inside AEAD payload

All four headers (`H1..H4`) are guaranteed distinct and never collide with `0x01..0x04`.

### 3.2 2-Message Authenticated Handshake (Noise-IK Style)

Uses X25519 + HKDF-SHA256 + ChaCha20-Poly1305:
- **Msg 1 (`Initiator -> Responder`)**:
  `H1 (4B) || e_i_pub (32B) || aead_encrypt(k_msg1, nonce=0, aad=H1||e_i_pub, s_i_pub (32B) || timestamp_sec (8B) || random_pad)`
  - DH1: `X25519(e_i_priv, s_r_pub)`
  - `k_msg1, ck1 = HKDF(psk || DH1, "veilmesh-obfudp-msg1-v1")`
- **Msg 2 (`Responder -> Initiator`)**:
  `H2 (4B) || e_r_pub (32B) || aead_encrypt(k_msg2, nonce=0, aad=H2||e_r_pub, confirmation (8B) || random_pad)`
  - DH2: `X25519(s_i_priv, s_r_pub)` (computed after decrypting `s_i_pub`)
  - DH3: `X25519(e_r_priv, e_i_pub)`
  - DH4: `X25519(e_r_priv, s_i_pub)`
  - `k_msg2, ck2 = HKDF(psk || ck1 || DH2 || DH3 || DH4, "veilmesh-obfudp-msg2-v1")`
- **Session Keys**:
  - `(k_i2r, k_r2i) = HKDF(chaining_key, "veilmesh-obfudp-transport")`
  - Initiator sends on `k_i2r`, receives on `k_r2i`; Responder mirrors.

### 3.3 Transport Frame

Wire format: `H3 (4B) || counter (8B LE) || aead_encrypt(k_dir, nonce=[0;4]||counter, aad=H3||counter, frame_type (1B) || payload_len (2B BE) || payload || pad)`

- `FrameType`: `0x01 = IpPacket`, `0x02 = Keepalive`, `0x03 = Control`, `0x04 = ReflectProbe`.
- **Anti-Replay**: 64-bit sliding window (`ReplayWindow`) checked **after** AEAD verification so spoofed packets cannot shift the window.

## 4. Cross-Border Plane: `StealthTLS`

Purpose: Censorship-resistant TCP:443 transport for rendezvous signaling and optional cross-border L4/L5 streams.

### 4.1 ClientHello Mimicry & REALITY-Style Authentication

- Client emits a pure-Rust TLS 1.3 `ClientHello` record (`ContentType=0x16`, `LegacyVersion=0x0301`, `HandshakeType=0x01`) mimicking Chrome 130+:
  - Leading GREASE cipher suite, realistic TLS 1.3 & 1.2 cipher suites
  - `server_name` (SNI) set to cover domain
  - `supported_versions` (GREASE + TLS 1.3 + TLS 1.2)
  - `supported_groups` (GREASE + X25519 + P-256 + P-384)
  - `application_layer_protocol_negotiation` (`h2`, `http/1.1`)
  - `key_share` (X25519 ephemeral public key `e_c_pub`)
  - `signature_algorithms`, `ec_point_formats`, `psk_key_exchange_modes`, trailing GREASE extension
- **32-byte `SessionID` Auth Token**:
  - `shared = X25519(e_c_priv, server_static_x25519_pub)`
  - `auth_key = HKDF-SHA256(shared, "veilmesh-stealthtls-auth")`
  - `plaintext = timestamp_sec (8B BE) || short_id (8B)` (16B)
  - `ciphertext_and_tag = ChaCha20-Poly1305(auth_key, nonce=client_random[0..12], aad=short_id, plaintext)` (32B)
  - Note: Client random carries the 12-byte nonce implicitly inside its 32 random bytes.
- **Server Verification & Transparent Fallback**:
  1. Server reads initial bytes into a bounded `PeekBuf` (`<= 8192B`, strict timeout e.g. 5s).
  2. Parses TLS record & `ClientHello`, extracts `e_c_pub`, `client_random`, and 32-byte `session_id`.
  3. Computes `auth_key`, decrypts `session_id`, verifies `short_id` matches, verifies `|now - timestamp_sec| <= 60s`, and checks in-memory replay cache for `session_id`.
  4. **On ANY failure** (plain HTTP `GET`, random bytes, wrong `short_id`, expired timestamp, replayed `session_id`, malformed TLS):
     - Opens TCP connection to `config.fallback_addr`.
     - Replays the exact untouched `PeekBuf` bytes.
     - Executes `tokio::io::copy_bidirectional` transparently.
- **Server Response & Session Upgrade**:
  - Sends realistic TLS 1.3 `ServerHello` carrying `e_s_pub` (X25519 key share) and echoed `session_id`.
  - Both sides derive bidirectional keys via `HKDF-SHA256(X25519(e_c, e_s) || shared, "veilmesh-stealthtls-session")`.

### 4.2 AnyTLS-Style Record Framing & Initial Padding (StealthTLS v2)

- **Strict RFC 8446 Record Fragmentation**:
  - Application data is framed inside TLS Application Data records (`0x17 0x03 0x03 <len:u16 BE>`).
  - Outbound `TLSInnerPlaintext` is strictly capped at `MAX_TLS_PLAINTEXT_LEN = 16384` bytes (max `16381` data bytes per frame after the 3-byte inner header). Larger payloads are automatically fragmented before AEAD encryption.
  - Inbound records exceeding `MAX_TLS_CIPHERTEXT_LEN = 16640` bytes (`2^14 + 256`) or decrypted plaintexts exceeding `16384` bytes are rejected with `FrameTooLarge`.
- **Inner Plaintext Format**: `frame_kind (1B: 0x01=Data, 0x02=Padding, 0x03=Close, 0x04=HandshakeMimic) || data_len (2B BE) || data || random_pad`.
- **Post-ServerHello TLS 1.3 Mimicry Flight (`MimicProfile`)**:
  - After `ServerHello`, server emits middlebox-compatibility `ChangeCipherSpec` (`0x14 0x03 0x03 0x00 0x01 0x01`) followed by AEAD-encrypted `KIND_HANDSHAKE_MIMIC (0x04)` records whose lengths mirror `EncryptedExtensions` / `Certificate` / `CertificateVerify` / `Finished` cadence (last flight frame carries marker `[0x01]`).
  - Client consumes server CCS + mimic flight, emits middlebox `ChangeCipherSpec` + encrypted `Finished` mimic record, then enters steady-state AnyTLS-padded data frames.
  - `StealthReader` transparently skips `KIND_HANDSHAKE_MIMIC`, `KIND_PADDING`, and a single initial middlebox CCS.
- **Chrome 130+ ClientHello Calibration**:
  - Hybrid `X25519MLKEM768` (`0x11EC`, 1184B structurally valid FIPS 203 ML-KEM-768 `ek` with all 768 12-bit coefficients strictly `< 3329` + 32B X25519 = 1216B) alongside `X25519` (`0x001D`).
  - Per-connection Fisher-Yates permutation of non-fixed extensions while keeping leading/trailing GREASE and final `padding (0x0015)` conventions.
  - Modern extensions included: `status_request (0x0005)`, `signed_certificate_timestamp (0x0012)`, `compress_certificate (0x001B)`, `padding (0x0015)`.
- **Cancel-Safe Split Duplex**: `StealthStream::into_split(self) -> (StealthReader, StealthWriter)` backed by `tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf}` (zero `Mutex`, cancel-safe concurrent read/write).
- For the first `N` outbound packets (`PaddingScheme`), payloads are split into randomized chunks and padded with `Padding` frames to defeat TLS-in-TLS handshake length fingerprinting.

## 5. Rendezvous Server Protocol (over `StealthTLS`)

Length-prefixed (`u32 BE` length, max 256 KiB) JSON envelopes over `StealthStream`:

- `RegisterEndpoints { node_id, e2ee_endpoints_blob, ttl_sec }` -> `Ack`
- `QueryPeer { target_node_id }` -> `PeerEndpoints { node_id, e2ee_endpoints_blob }` \| `NotFound`
- `PunchSync { from_node_id, target_node_id, e2ee_envelope }` -> blind live delivery to online target peer
- `PutPolicySnapshot { network_id, epoch, signed_e2ee_blob }` -> `Ack` (accepts strictly increasing `epoch`)
- `GetPolicySnapshot { network_id }` -> `PolicySnapshot { network_id, epoch, signed_e2ee_blob }` \| `NotFound`
- `MeshRelayRequest { ... }` -> **Rejected (`RelayDisabled`)** when `--allow-mesh-relay=false` (default).

## 6. OpenWrt `fw4` (`nftables`) + OpenClash/PassWall Coexistence Design

1. **Daemon Loop Avoidance**: All outbound encrypted UDP/TCP sockets created by `veilmesh` set `SO_MARK` (default `0x564D` / configurable) so OpenClash/PassWall/HomeProxy TPROXY/REDIRECT rules skip VeilMesh's own transport packets.
2. **Transparent Exit Passthrough (`openwrt_passthrough`)**:
   - Decrypted packets from remote Mesh peers are injected onto the `veilmesh` TUN interface placed in OpenWrt's `lan` firewall zone (or dedicated zone forwarding to `wan` with `PREROUTING` compatibility).
   - Traffic enters OpenWrt's normal routing/PREROUTING pipeline so OpenClash/PassWall/HomeProxy transparently apply their existing rules without any double-proxy configuration on mobile/desktop clients.
   - `MASQUERADE` and TCP MSS clamping (`clamp to pmtu`) are applied inside a dedicated `table inet veilmesh` so shutdown/cleanup is atomic and never disturbs native `fw4` tables.
3. **DNS Handoff**: Clients using an OpenWrt exit can forward DNS queries over the Mesh to the OpenWrt local resolver (`dnsmasq` / OpenClash Fake-IP DNS).
