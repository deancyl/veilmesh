//! Authenticated StealthTLS rendezvous client with shared-socket STUN probing,
//! zero-knowledge E2EE endpoint discovery, and obfuscated UDP hole-punching (`obf-punch`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use core_identity::invite::network_bucket_id;
use core_identity::{Ipv4Cidr, NetworkId, NodeId, NodeKeyPair, SignedPolicyDocument};
use core_nat::{
    decode_stun_message, encode_binding_request, execute_birthday_paradox_punch,
    infer_port_stride, predict_next_ports, NatType, PROBE_KIND_ACK, PROBE_KIND_SYN,
};
use core_obfudp::{FitnessSample, FrameType};
use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthStream};
use core_tun::create_marked_tcp_socket;
use rand::RngCore;
use rendezvous_server::{
    current_unix_sec, encode_frame, registration_digest_with_bucket, ClientMessage, FrameBuffer,
    PeerEndpointEntry, ServerMessage,
};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, oneshot, watch, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use crate::config::StaticPeerSpec;
use crate::runtime::{build_obf_punch_probe, derive_punch_probe_key, PunchCoordCmd, SharedDataPlane};

const STUN_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);
const RECONNECT_BACKOFF: Duration = Duration::from_secs(2);
const REGISTRATION_TTL_SEC: u64 = 120;
const EP_FALLBACK_DOMAIN: &[u8] = b"veilmesh-ep-fallback-v1";

/// Minimum fitness score advantage required to migrate an active session to a new endpoint.
pub const PATH_HYSTERESIS_MARGIN: i64 = 150;

/// Extra hysteresis margin preventing active `LanPhysical` paths from flapping down to public/CGNAT.
pub const LAN_DEMOTION_HYSTERESIS_MARGIN: i64 = 250;

/// Grace window protecting a freshly adopted incumbent from premature eviction while Noise_IK completes.
pub const INCUMBENT_HANDSHAKE_GRACE: Duration = Duration::from_secs(8);

/// Minimum interval before re-exploring paths for a peer that already has a healthy active session.
pub const HEALTHY_REEXPLORE_INTERVAL: Duration = Duration::from_secs(60);

/// Stagger delay after sending `IP_TTL=2` opener probes so both peers establish their
/// local NAT `masquerade` pinholes before normal-TTL probes traverse the WAN.
/// Must comfortably exceed `PunchSync -> PunchDeliver` relay RTT (~150-200ms in WSL2/WAN)
/// so the initiator's normal-TTL SYN never arrives before the responder's opener.
pub const LOW_TTL_OPENER_DELAY: Duration = Duration::from_millis(450);

/// Gap between redundant normal-TTL punch probes to survive lossy links (e.g. 3% netem loss).
const PUNCH_BURST_GAP: Duration = Duration::from_millis(30);

/// TTL used for opener probes: traverses local NAT `postrouting masquerade` (TTL 2->1)
/// and expires at the next hop (TTL 1->0) without poisoning peer `nf_conntrack`.
const LOW_TTL_OPENER_VALUE: u32 = 2;

/// Global guard ensuring `set_ttl(2)` -> `try_send_to` -> `set_ttl(orig_ttl)` never overlaps.
static OPENER_TTL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Backoff applied after 2 failed punch attempts so stale Linux 30s UDP conntrack entries expire naturally.
pub const FAILED_PUNCH_BACKOFF: Duration = Duration::from_secs(35);

/// Cooldown before retrying Birthday Paradox fallback for the same hard-symmetric NAT peer.
pub const BIRTHDAY_PUNCH_COOLDOWN: Duration = Duration::from_secs(60);

/// Bounded socket count / probes / timeout for hard-symmetric NAT Birthday Paradox fallback.
pub const BIRTHDAY_SOCKET_COUNT: usize = 16;
pub const BIRTHDAY_PROBES_PER_SOCKET: usize = 4;
pub const BIRTHDAY_TIMEOUT: Duration = Duration::from_secs(2);

/// Conservative default RTT (ms) used when an inbound probe lacks a matching outbound timestamp.
const DEFAULT_UNMEASURED_RTT_MS: u32 = 100;

/// Minimum number of heuristically predicted ports for `SymmetricIncremental` spraying.
pub const SYM_PREDICT_PORT_COUNT_MIN: usize = 8;
/// Maximum number of heuristically predicted ports for `SymmetricIncremental` spraying.
pub const SYM_PREDICT_PORT_COUNT_MAX: usize = 16;
/// Default number of heuristically predicted ports for `SymmetricIncremental` spraying.
pub const DEFAULT_SYM_PREDICT_PORT_COUNT: usize = 12;

/// Heuristic path tier classification for candidate endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointTier {
    LanPhysical,
    DirectIpv6,
    DirectPublicIpv4,
    OverlayCgnat,
}

impl EndpointTier {
    /// Classify a candidate `SocketAddr` into a heuristic path tier.
    pub fn classify(addr: SocketAddr) -> Self {
        match addr.ip() {
            IpAddr::V4(v4) => {
                if is_rfc1918_v4(v4) || v4.is_loopback() {
                    Self::LanPhysical
                } else if is_cgnat_v4(v4) || is_benchmark_v4(v4) {
                    Self::OverlayCgnat
                } else {
                    Self::DirectPublicIpv4
                }
            }
            IpAddr::V6(_) => Self::DirectIpv6,
        }
    }

    /// Tier bonus points in the path fitness equation.
    pub fn bonus(self) -> i64 {
        match self {
            Self::LanPhysical => 1000,
            Self::DirectIpv6 => 700,
            Self::DirectPublicIpv4 => 500,
            Self::OverlayCgnat => 200,
        }
    }

    /// Stable snake_case identifier for diagnostics JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LanPhysical => "lan_physical",
            Self::DirectIpv6 => "direct_ipv6",
            Self::DirectPublicIpv4 => "direct_public_ipv4",
            Self::OverlayCgnat => "overlay_cgnat",
        }
    }
}

/// Heuristic + evolutionary fitness evaluation for a peer endpoint candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathFitness {
    pub endpoint: SocketAddr,
    pub tier: EndpointTier,
    pub rtt_ms: u32,
    pub loss_pct: u8,
    pub score: i64,
}

impl PathFitness {
    /// Compute `score = tier_bonus - (rtt_ms * 2) - (loss_pct * 10)`.
    pub fn evaluate(endpoint: SocketAddr, rtt_ms: u32, loss_pct: u8) -> Self {
        let tier = EndpointTier::classify(endpoint);
        let score = tier.bonus() - (rtt_ms as i64 * 2) - (loss_pct as i64 * 10);
        Self {
            endpoint,
            tier,
            rtt_ms,
            loss_pct,
            score,
        }
    }
}

/// Outcome of evaluating a confirmed `obf-punch` probe endpoint against the incumbent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointDecision {
    Adopted(PathFitness),
    Migrated {
        from: PathFitness,
        to: PathFitness,
    },
    RefreshedSameEndpoint(PathFitness),
    RejectedByHysteresis {
        incumbent: PathFitness,
        challenger: PathFitness,
    },
}

/// Tracks exploration cadence, probe RTT timestamps, and hysteresis-protected active endpoints.
#[derive(Debug, Default)]
pub struct EndpointSelector {
    last_explored_at: HashMap<NodeId, Instant>,
    last_birthday_at: HashMap<NodeId, Instant>,
    active_endpoint_score: HashMap<NodeId, PathFitness>,
    incumbent_adopted_at: HashMap<NodeId, Instant>,
    probe_sent_at: HashMap<([u8; 16], SocketAddr), Instant>,
    failed_attempts: HashMap<NodeId, u32>,
}

impl EndpointSelector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn failed_attempts(&self, peer_id: &NodeId) -> u32 {
        self.failed_attempts.get(peer_id).copied().unwrap_or(0)
    }

    pub fn should_try_birthday_fallback(&self, peer_id: &NodeId, now: Instant) -> bool {
        match self.last_birthday_at.get(peer_id) {
            Some(&last) => now.saturating_duration_since(last) >= BIRTHDAY_PUNCH_COOLDOWN,
            None => true,
        }
    }

    pub fn mark_birthday_attempt(&mut self, peer_id: NodeId, now: Instant) {
        self.last_birthday_at.insert(peer_id, now);
    }

    /// Returns `true` when we should send `PunchSync` & obfuscated SYN probes for `peer_id`.
    /// - Healthy active peers wait `HEALTHY_REEXPLORE_INTERVAL` (60s).
    /// - After 2 consecutive failed attempts, backs off to `FAILED_PUNCH_BACKOFF` (35s)
    ///   so stale Linux 30s `nf_conntrack` UDP entries can expire instead of being refreshed.
    pub fn should_explore_peer(
        &self,
        peer_id: &NodeId,
        has_active_session: bool,
        now: Instant,
    ) -> bool {
        if !has_active_session {
            let attempts = self.failed_attempts.get(peer_id).copied().unwrap_or(0);
            if attempts >= 2 {
                if let Some(&last) = self.last_explored_at.get(peer_id) {
                    return now.saturating_duration_since(last) >= FAILED_PUNCH_BACKOFF;
                }
            }
            return true;
        }
        match self.last_explored_at.get(peer_id) {
            Some(&last) => now.saturating_duration_since(last) >= HEALTHY_REEXPLORE_INTERVAL,
            None => true,
        }
    }

    /// Record that we just explored `peer_id`. If the peer currently has no active session,
    /// preserves a freshly adopted incumbent during `INCUMBENT_HANDSHAKE_GRACE` before clearing it,
    /// and increments the consecutive failed-attempt counter.
    pub fn mark_explored(&mut self, peer_id: NodeId, has_active_session: bool, now: Instant) {
        self.last_explored_at.insert(peer_id, now);
        if !has_active_session {
            let in_grace = self
                .incumbent_adopted_at
                .get(&peer_id)
                .is_some_and(|adopted| now.saturating_duration_since(*adopted) < INCUMBENT_HANDSHAKE_GRACE);
            if !in_grace {
                self.active_endpoint_score.remove(&peer_id);
                self.incumbent_adopted_at.remove(&peer_id);
            }
            *self.failed_attempts.entry(peer_id).or_insert(0) += 1;
        } else {
            self.failed_attempts.remove(&peer_id);
        }
    }

    /// Record outbound `obf-punch SYN` send timestamp so `obf-punch ACK` measures real RTT.
    pub fn record_probe_sent(&mut self, token: [u8; 16], addr: SocketAddr, now: Instant) {
        if self.probe_sent_at.len() > 256 {
            self.probe_sent_at
                .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(60));
        }
        self.probe_sent_at.insert((token, addr), now);
    }

    /// Compute measured RTT in milliseconds for a matching `(token, addr)` probe response.
    pub fn measure_probe_rtt_ms(
        &self,
        token: [u8; 16],
        addr: SocketAddr,
        now: Instant,
    ) -> Option<u32> {
        self.probe_sent_at.get(&(token, addr)).map(|sent| {
            now.saturating_duration_since(*sent)
                .as_millis()
                .min(u32::MAX as u128) as u32
        })
    }

    pub fn incumbent(&self, peer_id: &NodeId) -> Option<PathFitness> {
        self.active_endpoint_score.get(peer_id).copied()
    }

    /// Clear any cached incumbent for `peer_id` (e.g. after dead-link eviction).
    pub fn clear_incumbent(&mut self, peer_id: &NodeId) {
        self.active_endpoint_score.remove(peer_id);
        self.incumbent_adopted_at.remove(peer_id);
    }

    /// Decide whether to adopt, migrate, refresh, or reject `candidate` using hysteresis.
    pub fn evaluate_candidate(
        &mut self,
        peer_id: NodeId,
        has_active_session: bool,
        candidate: PathFitness,
    ) -> EndpointDecision {
        let now = Instant::now();
        self.failed_attempts.remove(&peer_id);
        match self.active_endpoint_score.get(&peer_id).copied() {
            None => {
                self.active_endpoint_score.insert(peer_id, candidate);
                self.incumbent_adopted_at.insert(peer_id, now);
                EndpointDecision::Adopted(candidate)
            }
            Some(incumbent) if incumbent.endpoint == candidate.endpoint => {
                self.active_endpoint_score.insert(peer_id, candidate);
                EndpointDecision::RefreshedSameEndpoint(candidate)
            }
            Some(incumbent) => {
                let demoting_lan = incumbent.tier == EndpointTier::LanPhysical
                    && candidate.tier != EndpointTier::LanPhysical;
                let required_margin = if demoting_lan {
                    if has_active_session {
                        LAN_DEMOTION_HYSTERESIS_MARGIN
                    } else {
                        PATH_HYSTERESIS_MARGIN
                    }
                } else if has_active_session {
                    PATH_HYSTERESIS_MARGIN
                } else {
                    1
                };
                if candidate.score >= incumbent.score.saturating_add(required_margin) {
                    self.active_endpoint_score.insert(peer_id, candidate);
                    self.incumbent_adopted_at.insert(peer_id, now);
                    EndpointDecision::Migrated {
                        from: incumbent,
                        to: candidate,
                    }
                } else {
                    EndpointDecision::RejectedByHysteresis {
                        incumbent,
                        challenger: candidate,
                    }
                }
            }
        }
    }
}

fn is_rfc1918_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_benchmark_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn is_link_local_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 169 && o[1] == 254
}

fn cidr_contains_v4(cidr: Ipv4Cidr, ip: Ipv4Addr) -> bool {
    if cidr.prefix_len == 0 {
        return true;
    }
    let shift = 32u32.saturating_sub(cidr.prefix_len as u32);
    let mask = if shift >= 32 { 0 } else { u32::MAX << shift };
    (u32::from(cidr.network) & mask) == (u32::from(ip) & mask)
}

/// Filter out loopback, link-local, FakeIP (`198.18.0.0/15`), and local virtual mesh CIDR IPs,
/// then order candidates by heuristic path tier (RFC1918 LAN first, global IPv6/IPv4 next, CGNAT last).
pub fn filter_and_order_local_ips(
    ips: Vec<IpAddr>,
    port: u16,
    mesh_cidr_v4: Ipv4Cidr,
) -> Vec<SocketAddr> {
    let mut filtered: Vec<SocketAddr> = Vec::new();
    for ip in ips {
        if ip.is_unspecified() || ip.is_loopback() {
            continue;
        }
        match ip {
            IpAddr::V4(v4) => {
                if is_link_local_v4(v4)
                    || is_benchmark_v4(v4)
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || cidr_contains_v4(mesh_cidr_v4, v4)
                {
                    continue;
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
            }
        }
        let sock = SocketAddr::new(ip, port);
        if !filtered.contains(&sock) {
            filtered.push(sock);
        }
    }
    filtered.sort_by_key(|a| std::cmp::Reverse(EndpointTier::classify(*a).bonus()));
    filtered
}

/// Parse local host IPv4 addresses from Linux `/proc/net/fib_trie`.
pub fn parse_linux_fib_trie(content: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut in_local = false;
    let mut last_ip: Option<Ipv4Addr> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with("Local:") {
            in_local = true;
            last_ip = None;
            continue;
        }
        if line.starts_with("Main:") {
            in_local = false;
            last_ip = None;
            continue;
        }
        if !in_local {
            continue;
        }
        if let Some(rest) = line.strip_prefix("|-- ") {
            let ip_str = rest.split_whitespace().next().unwrap_or("");
            last_ip = ip_str.parse::<Ipv4Addr>().ok();
        } else if line.starts_with("+-- ") {
            last_ip = None;
        } else if line.contains("/32 host LOCAL") {
            if let Some(ip) = last_ip {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Parse IPv4 addresses from `ip -4 -o addr show` output.
pub fn parse_ip_addr_show(output: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet" {
                if let Some(cidr_tok) = tokens.next() {
                    let ip_part = cidr_tok.split('/').next().unwrap_or("");
                    if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                        if !out.contains(&v4) {
                            out.push(v4);
                        }
                    }
                }
                break;
            }
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn enumerate_os_local_ips() -> Vec<IpAddr> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut size: u32 = 0;
    let rc = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) };
    if (rc != ERROR_INSUFFICIENT_BUFFER && rc != 0) || size < 4 {
        return Vec::new();
    }
    let words = ((size as usize) + 3) / 4;
    let mut buf = vec![0u32; words];
    let mut cap = (words * 4) as u32;
    let rc2 = unsafe { GetIpAddrTable(buf.as_mut_ptr() as *mut u8, &mut cap, 0) };
    if rc2 != 0 {
        return Vec::new();
    }
    let count = buf[0] as usize;
    let row_bytes = std::mem::size_of::<MibIpAddrRow>();
    let avail = ((cap as usize).saturating_sub(4)) / row_bytes;
    let n = count.min(avail);
    let base = unsafe { (buf.as_ptr() as *const u8).add(4) as *const MibIpAddrRow };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let row = unsafe { std::ptr::read_unaligned(base.add(i)) };
        out.push(IpAddr::V4(Ipv4Addr::from(row.dw_addr.to_ne_bytes())));
    }
    out
}

#[cfg(target_os = "linux")]
fn enumerate_os_local_ips() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/proc/net/fib_trie") {
        for v4 in parse_linux_fib_trie(&content) {
            out.push(IpAddr::V4(v4));
        }
    }
    if out.is_empty() {
        if let Ok(output) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for v4 in parse_ip_addr_show(&text) {
                    out.push(IpAddr::V4(v4));
                }
            }
        }
    }
    out
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn enumerate_os_local_ips() -> Vec<IpAddr> {
    Vec::new()
}

/// Configuration for connecting to the StealthTLS rendezvous server and dual-port reflector.
#[derive(Debug, Clone)]
pub struct RendezvousClientConfig {
    pub rendezvous_addr: SocketAddr,
    pub server_pubkey: [u8; 32],
    pub sni: String,
    pub short_id: [u8; 8],
    pub reflector_ports: (u16, u16),
    pub so_mark: Option<u32>,
    pub network_key: Option<[u8; 32]>,
}

/// Encrypted endpoint payload stored opaquely on the rendezvous server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointPayload {
    pub node_id: String,
    pub x25519_pub_hex: String,
    pub lan_addrs: Vec<SocketAddr>,
    pub mapped_addr: Option<SocketAddr>,
    pub nat_type: String,
}

impl EndpointPayload {
    pub fn candidate_addrs(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for addr in &self.lan_addrs {
            if !out.contains(addr) {
                out.push(*addr);
            }
        }
        if let Some(m) = self.mapped_addr {
            if !out.contains(&m) {
                out.push(m);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(EndpointTier::classify(*a).bonus()));
        out
    }
}

/// Parse `--reflector-ports <P1,P2>` (e.g. `"3478,3479"`).
pub fn parse_reflector_ports(raw: &str) -> Result<(u16, u16), String> {
    let parts: Vec<&str> = raw.split(',').map(|s| s.trim()).collect();
    if parts.len() != 2 {
        return Err(format!(
            "invalid --reflector-ports '{raw}': expected <P1,P2>"
        ));
    }
    let p1 = parts[0]
        .parse::<u16>()
        .map_err(|e| format!("invalid first port in --reflector-ports '{raw}': {e}"))?;
    let p2 = parts[1]
        .parse::<u16>()
        .map_err(|e| format!("invalid second port in --reflector-ports '{raw}': {e}"))?;
    if p1 == 0 || p2 == 0 {
        return Err(format!(
            "invalid --reflector-ports '{raw}': ports must be non-zero"
        ));
    }
    Ok((p1, p2))
}

/// Derive the symmetric ChaCha20-Poly1305 key used to encrypt peer endpoint blobs.
pub fn derive_endpoint_key(network_id: &NetworkId, network_key: Option<[u8; 32]>) -> [u8; 32] {
    if let Some(nk) = network_key {
        return nk;
    }
    warn!(
        network_id = %network_id,
        "Invite URI has no network_key (nk=); falling back to BLAKE3-derived endpoint encryption key"
    );
    let mut hasher = blake3::Hasher::new();
    hasher.update(EP_FALLBACK_DOMAIN);
    hasher.update(network_id.as_bytes());
    *hasher.finalize().as_bytes()
}

/// E2EE punch coordination envelope carried inside `ClientMessage::PunchSync` /
/// `ServerMessage::PunchDeliver`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PunchEnvelope {
    probe_token_hex: String,
    candidate_addrs: Vec<String>,
}

fn encrypt_json_blob<T: Serialize>(key: &[u8; 32], value: &T) -> Result<String, String> {
    let plaintext = serde_json::to_vec(value).map_err(|e| format!("serialize payload: {e}"))?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|e| format!("encrypt blob: {e}"))?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(hex::encode(out))
}

fn decrypt_json_blob<T: for<'de> Deserialize<'de>>(
    key: &[u8; 32],
    blob_hex: &str,
) -> Result<T, String> {
    let raw = hex::decode(blob_hex.trim()).map_err(|e| format!("decode hex blob: {e}"))?;
    if raw.len() < 12 + 16 {
        return Err("encrypted blob too short".to_string());
    }
    let (nonce_bytes, ct) = raw.split_at(12);
    let cipher = ChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| "encrypted blob authentication failed".to_string())?;
    serde_json::from_slice(&pt).map_err(|e| format!("parse decrypted payload: {e}"))
}

/// Encrypt an `EndpointPayload` with ChaCha20-Poly1305, returning hex(nonce[12] || ciphertext).
pub fn encrypt_endpoint_blob(key: &[u8; 32], payload: &EndpointPayload) -> Result<String, String> {
    encrypt_json_blob(key, payload)
}

/// Decrypt a hex-encoded `nonce[12] || ciphertext` blob produced by `encrypt_endpoint_blob`.
pub fn decrypt_endpoint_blob(key: &[u8; 32], blob_hex: &str) -> Result<EndpointPayload, String> {
    decrypt_json_blob(key, blob_hex)
}

pub(crate) fn format_nat_type(nat: NatType) -> String {
    match nat {
        NatType::Open => "Open".to_string(),
        NatType::FullCone => "FullCone".to_string(),
        NatType::RestrictedCone => "RestrictedCone".to_string(),
        NatType::PortRestricted => "PortRestricted".to_string(),
        NatType::SymmetricIncremental { stride } => format!("SymmetricIncremental({stride})"),
        NatType::SymmetricRandom => "SymmetricRandom".to_string(),
        NatType::Unknown => "Unknown".to_string(),
    }
}

/// Parse a peer's advertised `nat_type` string back into `NatType`.
pub fn parse_nat_type(raw: &str) -> NatType {
    let trimmed = raw.trim();
    match trimmed {
        "Open" => NatType::Open,
        "FullCone" => NatType::FullCone,
        "RestrictedCone" => NatType::RestrictedCone,
        "PortRestricted" => NatType::PortRestricted,
        "SymmetricRandom" => NatType::SymmetricRandom,
        "Unknown" => NatType::Unknown,
        other => {
            if let Some(inner) = other
                .strip_prefix("SymmetricIncremental(")
                .and_then(|s| s.strip_suffix(')'))
            {
                if let Ok(stride) = inner.trim().parse::<i32>() {
                    if stride != 0 {
                        return NatType::SymmetricIncremental { stride };
                    }
                }
            }
            NatType::Unknown
        }
    }
}

/// Expand candidate endpoints with bounded heuristic port predictions when a peer is
/// behind `NatType::SymmetricIncremental { stride }`, or when multiple public candidates
/// on the same IP exhibit a fixed non-zero port stride (and the peer is not explicitly
/// `NatType::SymmetricRandom`).
///
/// Guarantees:
/// - Never predicts for `NatType::SymmetricRandom`.
/// - Clamps predicted extra ports to `SYM_PREDICT_PORT_COUNT_MIN..=SYM_PREDICT_PORT_COUNT_MAX` (8..=16).
/// - Keeps all predicted ports strictly within `1..=65535`.
/// - Deduplicates against existing candidates while preserving original order first.
pub fn expand_symmetric_candidates(
    candidates: &[SocketAddr],
    nat_type: NatType,
    predict_count: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(candidates.len());
    for &addr in candidates {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if out.is_empty() || nat_type == NatType::SymmetricRandom {
        return out;
    }

    let anchor_and_stride: Option<(SocketAddr, i32)> = match nat_type {
        NatType::SymmetricIncremental { stride } if stride != 0 => out
            .iter()
            .copied()
            .rev()
            .find(|a| EndpointTier::classify(*a) != EndpointTier::LanPhysical)
            .or_else(|| out.last().copied())
            .map(|anchor| (anchor, stride)),
        _ => {
            // Infer stride only when at least 2 public candidates share the same IP.
            let mut ports_by_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();
            for &addr in &out {
                if EndpointTier::classify(addr) != EndpointTier::LanPhysical {
                    ports_by_ip.entry(addr.ip()).or_default().push(addr.port());
                }
            }
            let mut inferred = None;
            for &addr in &out {
                if let Some(ports) = ports_by_ip.get(&addr.ip()) {
                    if ports.len() >= 2 {
                        if let Some(stride) = infer_port_stride(ports) {
                            let last_port = *ports.last().unwrap_or(&addr.port());
                            inferred = Some((SocketAddr::new(addr.ip(), last_port), stride));
                            break;
                        }
                    }
                }
            }
            inferred
        }
    };

    let Some((anchor, stride)) = anchor_and_stride else {
        return out;
    };

    let count = predict_count.clamp(SYM_PREDICT_PORT_COUNT_MIN, SYM_PREDICT_PORT_COUNT_MAX);
    for port in predict_next_ports(anchor.port(), stride, count) {
        if port == 0 {
            continue;
        }
        let predicted = SocketAddr::new(anchor.ip(), port);
        if !out.contains(&predicted) {
            out.push(predicted);
        }
    }
    out
}

/// Collect local LAN candidate `SocketAddr`s matching the bound UDP port, excluding loopback,
/// link-local (`169.254.0.0/16`), FakeIP (`198.18.0.0/15`), and local virtual `mesh_cidr_v4`,
/// ordered with RFC1918 physical LAN first and CGNAT/overlay last.
pub fn collect_local_lan_addrs(udp_sock: &UdpSocket, mesh_cidr_v4: Ipv4Cidr) -> Vec<SocketAddr> {
    let Ok(local) = udp_sock.local_addr() else {
        return Vec::new();
    };
    let port = local.port();
    if !local.ip().is_unspecified() {
        return vec![local];
    }

    let mut raw_ips = enumerate_os_local_ips();
    if let Ok(probe_sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        // Connect UDP socket to a public IP (no packets sent) as fallback for preferred outbound IP.
        if probe_sock.connect("223.5.5.5:53").is_ok() {
            if let Ok(outbound) = probe_sock.local_addr() {
                if !outbound.ip().is_unspecified() && !raw_ips.contains(&outbound.ip()) {
                    raw_ips.push(outbound.ip());
                }
            }
        }
    }

    let mut out = filter_and_order_local_ips(raw_ips, port, mesh_cidr_v4);
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    out
}

async fn stun_probe_one(
    udp_sock: &UdpSocket,
    stun_waiters: &Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<Vec<u8>>>>>,
    target: SocketAddr,
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);
    let (tx, rx) = oneshot::channel();
    {
        let mut waiters = stun_waiters.lock().await;
        waiters.insert(tx_id, tx);
    }

    let req = encode_binding_request(tx_id, false, false);
    if let Err(e) = udp_sock.send_to(&req, target).await {
        trace!(error = %e, %target, "Failed to send STUN probe");
        let mut waiters = stun_waiters.lock().await;
        waiters.remove(&tx_id);
        return None;
    }

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(raw)) => match decode_stun_message(&raw) {
            Ok(msg) if msg.tx_id == tx_id => msg.effective_mapped_addr(),
            Ok(_) => None,
            Err(e) => {
                trace!(error = %e, %target, "Failed to decode STUN response");
                None
            }
        },
        _ => {
            let mut waiters = stun_waiters.lock().await;
            waiters.remove(&tx_id);
            None
        }
    }
}

/// Probe both reflector ports via the shared `udp_sock` and `plane.stun_waiters`.
/// Gracefully falls back to `(None, NatType::Unknown)` on timeout.
pub async fn probe_stun_via_shared_socket(
    udp_sock: &UdpSocket,
    stun_waiters: &Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<Vec<u8>>>>>,
    rdv_ip: IpAddr,
    reflector_ports: (u16, u16),
    timeout: Duration,
) -> (Option<SocketAddr>, NatType) {
    let p1 = SocketAddr::new(rdv_ip, reflector_ports.0);
    let p2 = SocketAddr::new(rdv_ip, reflector_ports.1);
    let (m1, m2) = tokio::join!(
        stun_probe_one(udp_sock, stun_waiters, p1, timeout),
        stun_probe_one(udp_sock, stun_waiters, p2, timeout),
    );
    let local = udp_sock.local_addr().ok();
    match (m1, m2) {
        (Some(a), Some(b)) => {
            let nat = if local == Some(a) {
                NatType::Open
            } else if a == b {
                NatType::PortRestricted
            } else if a.ip() == b.ip() {
                match infer_port_stride(&[a.port(), b.port()]) {
                    Some(stride) => NatType::SymmetricIncremental { stride },
                    None => NatType::SymmetricRandom,
                }
            } else {
                NatType::SymmetricRandom
            };
            (Some(a), nat)
        }
        (Some(a), None) | (None, Some(a)) => (Some(a), NatType::Unknown),
        (None, None) => (None, NatType::Unknown),
    }
}

async fn connect_rendezvous_stream(cfg: &RendezvousClientConfig) -> Result<StealthStream, String> {
    let tcp_sock = create_marked_tcp_socket(cfg.so_mark, cfg.rendezvous_addr.is_ipv6())
        .map_err(|e| format!("create marked TCP socket: {e}"))?;
    let tcp_stream = tcp_sock
        .connect(cfg.rendezvous_addr)
        .await
        .map_err(|e| format!("connect rendezvous {}: {e}", cfg.rendezvous_addr))?;
    let cli_cfg = StealthClientConfig {
        server_name: cfg.sni.clone(),
        server_public_key: cfg.server_pubkey,
        short_id: cfg.short_id,
        padding: PaddingScheme::default(),
    };
    StealthStream::connect(tcp_stream, &cli_cfg)
        .await
        .map_err(|e| format!("StealthTLS handshake failed: {e}"))
}

#[derive(Debug, Clone)]
struct PendingPunchPeer {
    node_id: NodeId,
    x25519_pub: [u8; 32],
}

pub(crate) fn deterministic_pair_token(a: &NodeId, b: &NodeId) -> [u8; 16] {
    let (first, second) = if a.as_bytes() <= b.as_bytes() {
        (a.as_bytes(), b.as_bytes())
    } else {
        (b.as_bytes(), a.as_bytes())
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veilmesh-punch-token-v1");
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();
    let mut tok = [0u8; 16];
    tok.copy_from_slice(&digest.as_bytes()[..16]);
    tok
}

/// Send a single `IP_TTL=2` obfuscated opener probe to each public IPv4 candidate to open
/// the local NAT `postrouting masquerade` pinhole without reaching/poisoning peer `nf_conntrack`.
/// Holds `OPENER_TTL_LOCK` strictly synchronously (zero `.await` while TTL is lowered) and
/// unconditionally restores the socket's original TTL.
fn send_low_ttl_openers(
    udp_sock: &UdpSocket,
    public_v4_candidates: &[SocketAddr],
    probe_key: &[u8; 32],
    token: &[u8; 16],
) {
    if public_v4_candidates.is_empty() {
        return;
    }
    let packets: Vec<(SocketAddr, Vec<u8>)> = public_v4_candidates
        .iter()
        .copied()
        .filter(|a| a.is_ipv4())
        .map(|addr| (addr, build_obf_punch_probe(probe_key, PROBE_KIND_SYN, token)))
        .collect();
    if packets.is_empty() {
        return;
    }
    let Ok(_guard) = OPENER_TTL_LOCK.lock() else {
        return;
    };
    let orig_ttl = udp_sock.ttl().unwrap_or(64);
    if udp_sock.set_ttl(LOW_TTL_OPENER_VALUE).is_ok() {
        for (addr, pkt) in &packets {
            let _ = udp_sock.try_send_to(pkt, *addr);
        }
        let _ = udp_sock.set_ttl(orig_ttl);
    }
}

async fn spray_punch_syn_coordinated(
    udp_sock: &UdpSocket,
    candidates: &[SocketAddr],
    probe_key: &[u8; 32],
    token: &[u8; 16],
    selector: &mut EndpointSelector,
    burst_count: u8,
    iat_jitter_ms: u16,
) {
    let (lan_candidates, public_candidates): (Vec<SocketAddr>, Vec<SocketAddr>) = candidates
        .iter()
        .copied()
        .partition(|a| EndpointTier::classify(*a) == EndpointTier::LanPhysical);

    let bursts = burst_count.clamp(1, 4);
    let jitter_cap_ms = u64::from(iat_jitter_ms).min(40);

    // 1. LAN RFC1918 / loopback candidates go out immediately at normal TTL.
    if !lan_candidates.is_empty() {
        spray_punch_syn(udp_sock, &lan_candidates, probe_key, token, selector).await;
    }

    // 2. For public candidates, both initiator and responder first emit IP_TTL=2 openers
    //    so each side opens its own NAT pinhole with its exact source port without
    //    poisoning the peer's Linux nf_conntrack table.
    if !public_candidates.is_empty() {
        send_low_ttl_openers(udp_sock, &public_candidates, probe_key, token);
        tokio::time::sleep(LOW_TTL_OPENER_DELAY).await;
        // 3. Fire `burst_count` (1..=4) normal-TTL bursts shaped by evolved `iat_jitter_ms`.
        for idx in 0..bursts {
            spray_punch_syn(udp_sock, &public_candidates, probe_key, token, selector).await;
            if idx + 1 < bursts {
                let jitter_ms = if jitter_cap_ms > 0 {
                    let mut r = [0u8; 1];
                    rand::rngs::OsRng.fill_bytes(&mut r);
                    u64::from(r[0]) % (jitter_cap_ms + 1)
                } else {
                    0
                };
                tokio::time::sleep(PUNCH_BURST_GAP + Duration::from_millis(jitter_ms)).await;
            }
        }
    }
}

async fn spray_punch_syn(
    udp_sock: &UdpSocket,
    candidates: &[SocketAddr],
    probe_key: &[u8; 32],
    token: &[u8; 16],
    selector: &mut EndpointSelector,
) {
    for &addr in candidates {
        let syn = build_obf_punch_probe(probe_key, PROBE_KIND_SYN, token);
        selector.record_probe_sent(*token, addr, Instant::now());
        let _ = udp_sock.send_to(&syn, addr).await;
    }
}

async fn send_client_msg(stream: &mut StealthStream, msg: &ClientMessage) -> Result<(), String> {
    let raw = encode_frame(msg).map_err(|e| format!("encode rendezvous frame: {e}"))?;
    stream
        .send_data(&raw)
        .await
        .map_err(|e| format!("send rendezvous frame: {e}"))
}

async fn send_registration(
    stream: &mut StealthStream,
    node_keys: &NodeKeyPair,
    bucket_hex: &str,
    ep_key: &[u8; 32],
    local_payload: &EndpointPayload,
) -> Result<(), String> {
    let blob = encrypt_endpoint_blob(ep_key, local_payload)?;
    let ts = current_unix_sec();
    let node_id = node_keys.node_id();
    let digest = registration_digest_with_bucket(&node_id, ts, &blob, Some(bucket_hex));
    let sig = node_keys.sign(&digest);
    let msg = ClientMessage::RegisterEndpoints {
        node_id: node_id.to_hex(),
        e2ee_endpoints_blob: blob,
        ttl_sec: REGISTRATION_TTL_SEC,
        timestamp_sec: ts,
        signature_hex: hex::encode(sig),
        network_bucket: Some(bucket_hex.to_string()),
    };
    send_client_msg(stream, &msg).await
}

async fn handle_discovered_peers(
    peers: Vec<PeerEndpointEntry>,
    local_node_id: &NodeId,
    local_candidates: &[SocketAddr],
    ep_key: &[u8; 32],
    stream: &mut StealthStream,
    plane: &SharedDataPlane,
    sync_selector: &mut EndpointSelector,
) {
    let advertised: Vec<String> = local_candidates.iter().map(|a| a.to_string()).collect();

    for entry in peers {
        let payload = match decrypt_endpoint_blob(ep_key, &entry.e2ee_endpoints_blob) {
            Ok(p) => p,
            Err(e) => {
                trace!(peer = %entry.node_id, error = %e, "Failed to decrypt peer endpoint blob");
                continue;
            }
        };
        let Ok(peer_id) = NodeId::from_hex(&payload.node_id) else {
            continue;
        };
        if peer_id == *local_node_id {
            continue;
        }
        let Ok(x_bytes) = hex::decode(&payload.x25519_pub_hex) else {
            continue;
        };
        let Ok(x25519_pub): Result<[u8; 32], _> = x_bytes.try_into() else {
            continue;
        };
        let candidates = payload.candidate_addrs();
        if candidates.is_empty() {
            continue;
        }
        let has_active_session = {
            let table = plane.sessions.lock().await;
            table.active_receiver_index(peer_id.as_bytes()).is_some()
        };
        let now = Instant::now();
        if !sync_selector.should_explore_peer(&peer_id, has_active_session, now) {
            trace!(
                peer = %peer_id,
                has_active_session,
                failed_attempts = sync_selector.failed_attempts(&peer_id),
                "Skipping PunchSync during backoff/healthy interval"
            );
            continue;
        }
        // After >=2 failed attempts with no active session, use a deterministic pair leader
        // (`local_node_id < peer_id`) so both peers stay quiet together for the full
        // FAILED_PUNCH_BACKOFF (35s > Linux 30s UNREPLIED nf_conntrack UDP timeout) instead
        // of refreshing each other's poisoned NAT entries out of phase.
        if !has_active_session
            && sync_selector.failed_attempts(&peer_id) >= 2
            && *local_node_id.as_bytes() > *peer_id.as_bytes()
        {
            trace!(
                peer = %peer_id,
                failed_attempts = sync_selector.failed_attempts(&peer_id),
                "Deferring backoff-retry PunchSync to deterministic peer leader"
            );
            continue;
        }
        sync_selector.mark_explored(peer_id, has_active_session, now);
        let token = deterministic_pair_token(local_node_id, &peer_id);
        let punch_env = PunchEnvelope {
            probe_token_hex: hex::encode(token),
            candidate_addrs: advertised.clone(),
        };
        if let Ok(e2ee_envelope) = encrypt_json_blob(ep_key, &punch_env) {
            let punch_msg = ClientMessage::PunchSync {
                from_node_id: local_node_id.to_hex(),
                target_node_id: peer_id.to_hex(),
                e2ee_envelope,
            };
            let _ = send_client_msg(stream, &punch_msg).await;
        }
        let peer_nat = parse_nat_type(&payload.nat_type);
        let _ = plane.punch_cmd_tx.try_send(PunchCoordCmd::RegisterAndSpray {
            peer_id,
            x25519_pub,
            token,
            candidates,
            nat_type: peer_nat,
        });
        debug!(
            peer = %peer_id,
            peer_nat = %payload.nat_type,
            "Sent PunchSync and dispatched peer to permanent punch coordinator"
        );
    }
}

async fn confirm_peer_endpoint(
    plane: &SharedDataPlane,
    udp_sock: &UdpSocket,
    local_node_id: NodeId,
    pending: &PendingPunchPeer,
    token: [u8; 16],
    kind: u8,
    confirmed_addr: SocketAddr,
    selector: &mut EndpointSelector,
) {
    let has_active_session = {
        let table = plane.sessions.lock().await;
        table
            .active_receiver_index(pending.node_id.as_bytes())
            .is_some()
    };
    if !has_active_session
        && !plane
            .peer_endpoints
            .read()
            .await
            .contains_key(&pending.node_id)
    {
        selector.clear_incumbent(&pending.node_id);
    }

    let measured_rtt = selector.measure_probe_rtt_ms(token, confirmed_addr, Instant::now());
    let prev_rtt = selector.incumbent(&pending.node_id).map(|f| f.rtt_ms);
    let rtt_ms = measured_rtt.unwrap_or(DEFAULT_UNMEASURED_RTT_MS);
    let jitter_ms = prev_rtt.map(|p| p.abs_diff(rtt_ms)).unwrap_or(0);
    plane
        .record_obf_fitness_sample(FitnessSample {
            rtt_ms,
            loss_pct: 0.0,
            jitter_ms,
            handshake_ok: true,
            blocked_signal: false,
        })
        .await;
    let candidate = PathFitness::evaluate(confirmed_addr, rtt_ms, 0);
    let decision = selector.evaluate_candidate(pending.node_id, has_active_session, candidate);

    match decision {
        EndpointDecision::RejectedByHysteresis {
            incumbent,
            challenger,
        } => {
            debug!(
                peer = %pending.node_id,
                incumbent = %incumbent.endpoint,
                incumbent_score = incumbent.score,
                challenger = %challenger.endpoint,
                challenger_score = challenger.score,
                "Hysteresis kept incumbent peer endpoint; ignoring inferior/noisy obf-punch candidate"
            );
            return;
        }
        EndpointDecision::RefreshedSameEndpoint(fitness) => {
            plane
                .peer_endpoints
                .write()
                .await
                .insert(pending.node_id, fitness);
            if kind == PROBE_KIND_ACK {
                if let Some(rtt) = measured_rtt {
                    let mut router = plane.router.write().await;
                    router.record_link_received(pending.node_id, local_node_id, true, Some(rtt));
                }
            }
            return;
        }
        EndpointDecision::Adopted(fitness) | EndpointDecision::Migrated { to: fitness, .. } => {
            let spec = StaticPeerSpec {
                node_id: pending.node_id,
                x25519_pub: pending.x25519_pub,
                addr: confirmed_addr,
            };
            {
                let mut map = plane.known_peers.write().await;
                map.insert(pending.x25519_pub, spec);
            }
            {
                let mut ep_map = plane.peer_endpoints.write().await;
                ep_map.insert(pending.node_id, fitness);
            }

            // Dynamic /32 bypass route hook when Windows split-default exit routes are active.
            if let IpAddr::V4(v4) = confirmed_addr.ip() {
                let mut guard_slot = plane.exit_route_guard.lock().await;
                if let Some(ref mut guard) = *guard_slot {
                    if let Err(e) = guard.add_bypass_ip(v4) {
                        warn!(
                            peer = %pending.node_id,
                            ip = %v4,
                            error = %e,
                            "Failed to install dynamic /32 bypass route for selected peer endpoint"
                        );
                    } else {
                        debug!(
                            peer = %pending.node_id,
                            ip = %v4,
                            "Installed dynamic /32 bypass route for selected peer endpoint"
                        );
                    }
                }
            }

            // If migrating an already-active session, emit an authenticated Keepalive on the new
            // endpoint immediately so the remote peer's SessionTable roams without re-handshaking.
            if has_active_session {
                let ka_frame = {
                    let mut table = plane.sessions.lock().await;
                    table
                        .encrypt_for_peer(pending.node_id.as_bytes(), FrameType::Keepalive, &[])
                        .ok()
                        .map(|(_, frame)| frame)
                };
                if let Some(frame) = ka_frame {
                    let _ = udp_sock.send_to(&frame, confirmed_addr).await;
                }
            }

            if kind == PROBE_KIND_ACK {
                if let Some(rtt) = measured_rtt {
                    let mut router = plane.router.write().await;
                    router.record_link_received(pending.node_id, local_node_id, true, Some(rtt));
                }
            }

            info!(
                peer = %pending.node_id,
                addr = %confirmed_addr,
                tier = fitness.tier.as_str(),
                score = fitness.score,
                rtt_ms = fitness.rtt_ms,
                migrated = matches!(decision, EndpointDecision::Migrated { .. }),
                "Heuristic obf-punch path selected"
            );
        }
    }
}

/// Permanent punch coordinator loop decoupled from rendezvous connectivity.
/// Owns `punch_rx`, `pending_by_token`, and `EndpointSelector`, accepting
/// `PunchCoordCmd::RegisterAndSpray` from LAN discovery, `VMPCH1` in-band upgrade,
/// and Rendezvous discovery alike.
pub fn spawn_punch_coordinator_loop(
    local_node_id: NodeId,
    udp_sock: Arc<UdpSocket>,
    plane: SharedDataPlane,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut punch_rx = plane.punch_events_tx.subscribe();
        let mut cmd_rx = match plane.punch_cmd_rx.lock().await.take() {
            Some(rx) => rx,
            None => {
                warn!("spawn_punch_coordinator_loop called more than once; exiting duplicate");
                return;
            }
        };
        let mut pending_by_token: HashMap<[u8; 16], PendingPunchPeer> = HashMap::new();
        let mut selector = EndpointSelector::new();

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    match cmd {
                        PunchCoordCmd::RegisterAndSpray {
                            peer_id,
                            x25519_pub,
                            token,
                            candidates,
                            nat_type,
                        } => {
                            if peer_id == local_node_id || candidates.is_empty() {
                                continue;
                            }
                            let revoked = {
                                let r = plane.revoked_nodes.read().await;
                                r.contains(&peer_id.to_hex())
                            };
                            if revoked {
                                continue;
                            }
                            pending_by_token.insert(
                                token,
                                PendingPunchPeer {
                                    node_id: peer_id,
                                    x25519_pub,
                                },
                            );

                            let has_active_session = {
                                let table = plane.sessions.lock().await;
                                table.active_receiver_index(peer_id.as_bytes()).is_some()
                            };
                            let now = Instant::now();
                            if !selector.should_explore_peer(&peer_id, has_active_session, now) {
                                continue;
                            }
                            let prev_failures = selector.failed_attempts(&peer_id);
                            selector.mark_explored(peer_id, has_active_session, now);

                            if !has_active_session && prev_failures > 0 {
                                plane
                                    .record_obf_fitness_sample(FitnessSample {
                                        rtt_ms: 500,
                                        loss_pct: 100.0,
                                        jitter_ms: 50,
                                        handshake_ok: false,
                                        blocked_signal: prev_failures >= 2,
                                    })
                                    .await;
                            }

                            let probe_key = {
                                let psk = *plane.network_psk.read().await;
                                let nk = *plane.punch_network_key.read().await;
                                derive_punch_probe_key(&psk, nk.as_ref())
                            };
                            let punch_candidates = expand_symmetric_candidates(
                                &candidates,
                                nat_type,
                                DEFAULT_SYM_PREDICT_PORT_COUNT,
                            );
                            let genome = plane.active_obf_genome().await;
                            spray_punch_syn_coordinated(
                                &udp_sock,
                                &punch_candidates,
                                &probe_key,
                                &token,
                                &mut selector,
                                genome.burst_count,
                                genome.iat_jitter_ms,
                            )
                            .await;

                            if nat_type == NatType::SymmetricRandom
                                && !has_active_session
                                && prev_failures >= 1
                                && selector.should_try_birthday_fallback(&peer_id, now)
                            {
                                let base_ip = candidates
                                    .iter()
                                    .find(|a| EndpointTier::classify(**a) != EndpointTier::LanPhysical)
                                    .or_else(|| candidates.first())
                                    .map(|a| a.ip());
                                if let Some(target_ip) = base_ip {
                                    selector.mark_birthday_attempt(peer_id, now);
                                    let bday_key = probe_key;
                                    let bday_plane = plane.clone();
                                    let bday_peer = peer_id;
                                    let bday_x25519 = x25519_pub;
                                    tokio::spawn(async move {
                                        if let Ok((_sock, hit_addr)) = execute_birthday_paradox_punch(
                                            target_ip,
                                            &bday_key,
                                            token,
                                            BIRTHDAY_SOCKET_COUNT,
                                            BIRTHDAY_PROBES_PER_SOCKET,
                                            BIRTHDAY_TIMEOUT,
                                        )
                                        .await
                                        {
                                            bday_plane.known_peers.write().await.insert(
                                                bday_x25519,
                                                StaticPeerSpec {
                                                    node_id: bday_peer,
                                                    x25519_pub: bday_x25519,
                                                    addr: hit_addr,
                                                },
                                            );
                                            let _ = bday_plane
                                                .punch_events_tx
                                                .send((hit_addr, token, PROBE_KIND_ACK));
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
                punch_ev = punch_rx.recv() => {
                    match punch_ev {
                        Ok((src_addr, token, kind)) => {
                            if let Some(pending) = pending_by_token.get(&token).cloned() {
                                if kind == PROBE_KIND_ACK || kind == PROBE_KIND_SYN {
                                    confirm_peer_endpoint(
                                        &plane,
                                        &udp_sock,
                                        local_node_id,
                                        &pending,
                                        token,
                                        kind,
                                        src_addr,
                                        &mut selector,
                                    )
                                    .await;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    })
}

fn stun_refresh_interval() -> Duration {
    let secs = std::env::var("VEILMESH_STUN_REFRESH_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s >= 1)
        .unwrap_or(30);
    Duration::from_secs(secs)
}

/// After a WAN mapped-address change, emit normal Keepalive only to `LanPhysical` peers
/// and `IP_TTL=2` openers to public peers so we open our own new NAT pinhole without
/// poisoning remote Linux `nf_conntrack` (which would remap the peer's masquerade port).
async fn notify_active_peers_on_wan_change(
    local_node_id: &NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    probe_key: &[u8; 32],
) {
    let peer_ids: Vec<NodeId> = {
        let map = plane.known_peers.read().await;
        map.values().map(|p| p.node_id).collect()
    };
    for peer_id in peer_ids {
        let frame_res = {
            let mut table = plane.sessions.lock().await;
            if table.active_receiver_index(peer_id.as_bytes()).is_none() {
                continue;
            }
            table.encrypt_for_peer(peer_id.as_bytes(), FrameType::Keepalive, &[])
        };
        if let Ok((addr, frame)) = frame_res {
            let send_addr = plane
                .peer_endpoints
                .read()
                .await
                .get(&peer_id)
                .map(|pf| pf.endpoint)
                .unwrap_or(addr);
            if EndpointTier::classify(send_addr) == EndpointTier::LanPhysical {
                let _ = udp_sock.send_to(&frame, send_addr).await;
            } else {
                let token = deterministic_pair_token(local_node_id, &peer_id);
                send_low_ttl_openers(udp_sock, &[send_addr], probe_key, &token);
            }
        }
    }
}

/// Process a single decoded encrypted `LanBeacon`: register virtual IP, MagicDNS,
/// `discovered_pubkeys`, increment `lan_discovered_peers`, and dispatch to `PunchCoordCmd::RegisterAndSpray`.
pub async fn ingest_lan_beacon(
    beacon: &core_nat::lan_discovery::LanBeacon,
    src_addr: SocketAddr,
    local_node_id: NodeId,
    plane: &SharedDataPlane,
) -> bool {
    let Ok(peer_id) = NodeId::from_hex(&beacon.node_id_hex) else {
        return false;
    };
    if peer_id == local_node_id {
        return false;
    }
    let Ok(x_bytes) = hex::decode(&beacon.x25519_pub_hex) else {
        return false;
    };
    let Ok(x25519_pub): Result<[u8; 32], _> = x_bytes.try_into() else {
        return false;
    };
    let revoked = {
        let r = plane.revoked_nodes.read().await;
        r.contains(&peer_id.to_hex())
    };
    if revoked {
        return false;
    }
    let mut candidates: Vec<SocketAddr> = beacon
        .lan_addrs
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();
    if beacon.udp_port > 0 {
        let src_ep = SocketAddr::new(src_addr.ip(), beacon.udp_port);
        if !candidates.contains(&src_ep) {
            candidates.push(src_ep);
        }
    }
    if candidates.is_empty() {
        return false;
    }
    candidates.sort_by_key(|a| std::cmp::Reverse(EndpointTier::classify(*a).bonus()));

    let psk = *plane.network_psk.read().await;
    let net_id = NetworkId(psk);
    let cidr = *plane.mesh_cidr_v4.read().await;
    let addrs = core_identity::VirtualAddrs::derive_in_cidr(&net_id, &peer_id, cidr);
    {
        let mut ip_map = plane.ip_to_node.write().await;
        ip_map.insert(IpAddr::V4(addrs.ipv4), peer_id);
        ip_map.insert(IpAddr::V6(addrs.ipv6), peer_id);
    }
    plane.register_magic_dns_peer(&peer_id, addrs.ipv4).await;
    let is_new = {
        let mut disc = plane.discovered_pubkeys.write().await;
        let existed = disc.contains_key(&x25519_pub);
        disc.insert(
            x25519_pub,
            StaticPeerSpec {
                node_id: peer_id,
                x25519_pub,
                addr: candidates[0],
            },
        );
        !existed
    };
    if is_new {
        plane
            .metrics
            .lan_discovered_peers
            .fetch_add(1, Ordering::Relaxed);
    }
    let token = deterministic_pair_token(&local_node_id, &peer_id);
    let _ = plane.punch_cmd_tx.try_send(PunchCoordCmd::RegisterAndSpray {
        peer_id,
        x25519_pub,
        token,
        candidates,
        nat_type: NatType::Unknown,
    });
    true
}

/// Spawn the independent encrypted LAN peer discovery task (works completely offline).
pub fn spawn_lan_discovery_loop(
    lan_port: u16,
    local_node_id: NodeId,
    local_x25519_pub: [u8; 32],
    udp_sock: Arc<UdpSocket>,
    plane: SharedDataPlane,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    use core_nat::lan_discovery::{
        compute_broadcast_targets, decode_lan_beacon, encode_lan_beacon, LanBeacon,
        MAX_LAN_BEACON_SKEW_SECS,
    };

    tokio::spawn(async move {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), lan_port);
        let disc_sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                let fallback = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                match UdpSocket::bind(fallback).await {
                    Ok(s) => {
                        warn!(
                            port = lan_port,
                            bound = ?s.local_addr().ok(),
                            "LAN discovery port in use; fell back to ephemeral port"
                        );
                        s
                    }
                    Err(e2) => {
                        warn!(error = %e2, "Failed to bind LAN discovery fallback socket");
                        return;
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, port = lan_port, "Failed to bind LAN discovery socket");
                return;
            }
        };
        let _ = disc_sock.set_broadcast(true);
        let local_udp_port = udp_sock.local_addr().map(|a| a.port()).unwrap_or(0);
        let x25519_pub_hex = hex::encode(local_x25519_pub);
        let node_id_hex = local_node_id.to_hex();
        let start = Instant::now();
        let mut buf = [0u8; 2048];
        let mut next_bcast = tokio::time::Instant::now();

        loop {
            let sleep_until = next_bcast;
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(sleep_until) => {
                    let elapsed = start.elapsed();
                    let interval = if elapsed < Duration::from_secs(10) {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_secs(15)
                    };
                    next_bcast = tokio::time::Instant::now() + interval;

                    let mesh_cidr_v4 = *plane.mesh_cidr_v4.read().await;
                    let lan_addrs = collect_local_lan_addrs(&udp_sock, mesh_cidr_v4);
                    let secret = {
                        let nk = *plane.punch_network_key.read().await;
                        let psk = *plane.network_psk.read().await;
                        nk.unwrap_or(psk)
                    };
                    let beacon = LanBeacon {
                        node_id_hex: node_id_hex.clone(),
                        x25519_pub_hex: x25519_pub_hex.clone(),
                        udp_port: local_udp_port,
                        lan_addrs: lan_addrs.iter().map(|a| a.to_string()).collect(),
                        timestamp_sec: current_unix_sec(),
                    };
                    if let Ok(pkt) = encode_lan_beacon(&secret, &beacon) {
                        for target in compute_broadcast_targets(lan_port, &lan_addrs) {
                            let _ = disc_sock.send_to(&pkt, target).await;
                        }
                    }
                }
                recv_res = disc_sock.recv_from(&mut buf) => {
                    if let Ok((n, src_addr)) = recv_res {
                        let secret = {
                            let nk = *plane.punch_network_key.read().await;
                            let psk = *plane.network_psk.read().await;
                            nk.unwrap_or(psk)
                        };
                        let now_sec = current_unix_sec();
                        if let Ok(beacon) = decode_lan_beacon(&secret, &buf[..n], now_sec, MAX_LAN_BEACON_SKEW_SECS) {
                            let _ = ingest_lan_beacon(&beacon, src_addr, local_node_id, &plane).await;
                        }
                    }
                }
            }
        }
    })
}

/// Spawn the background rendezvous discovery, STUN probing, and `obf-punch` loop.
pub fn spawn_rendezvous_loop(
    cfg: RendezvousClientConfig,
    node_keys: NodeKeyPair,
    network_id: NetworkId,
    udp_sock: Arc<UdpSocket>,
    plane: SharedDataPlane,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ep_key = derive_endpoint_key(&network_id, cfg.network_key);
        let probe_key = derive_punch_probe_key(network_id.as_bytes(), cfg.network_key.as_ref());
        *plane.punch_network_key.write().await = cfg.network_key;
        let bucket_hex = hex::encode(network_bucket_id(&network_id));
        let network_id_hex = network_id.to_hex();
        let local_node_id = node_keys.node_id();
        let x25519_pub_hex = hex::encode(node_keys.x25519_public());
        let mut policy_rx = plane.policy_broadcast_tx.subscribe();

        loop {
            plane.rendezvous_connected.store(false, Ordering::Relaxed);
            if *shutdown_rx.borrow() {
                break;
            }

            let (mapped_addr, nat_type) = probe_stun_via_shared_socket(
                &udp_sock,
                &plane.stun_waiters,
                cfg.rendezvous_addr.ip(),
                cfg.reflector_ports,
                STUN_PROBE_TIMEOUT,
            )
            .await;
            *plane.local_nat_type.write().await = nat_type;
            *plane.local_mapped_addr.write().await = mapped_addr;
            let mesh_cidr_v4 = *plane.mesh_cidr_v4.read().await;
            let mut lan_addrs = collect_local_lan_addrs(&udp_sock, mesh_cidr_v4);
            if let Some(ref pm) = *plane.port_mapping.read().await {
                if !lan_addrs.contains(&pm.external_addr) {
                    lan_addrs.push(pm.external_addr);
                }
            }
            let mut last_lan_addrs = lan_addrs.clone();
            let mut last_mapped_addr = mapped_addr;
            let mut local_payload = EndpointPayload {
                node_id: local_node_id.to_hex(),
                x25519_pub_hex: x25519_pub_hex.clone(),
                lan_addrs,
                mapped_addr,
                nat_type: format_nat_type(nat_type),
            };
            let mut local_candidates = local_payload.candidate_addrs();
            info!(
                rendezvous = %cfg.rendezvous_addr,
                mapped = ?mapped_addr,
                nat = %local_payload.nat_type,
                candidates = local_candidates.len(),
                "Completed STUN probe; connecting to rendezvous server"
            );

            let mut stream = match connect_rendezvous_stream(&cfg).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = %e, rendezvous = %cfg.rendezvous_addr, "Rendezvous connect failed; retrying");
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(RECONNECT_BACKOFF) => continue,
                    }
                }
            };

            if let Err(e) = send_registration(
                &mut stream,
                &node_keys,
                &bucket_hex,
                &ep_key,
                &local_payload,
            )
            .await
            {
                warn!(error = %e, "Failed to send RegisterEndpoints");
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(RECONNECT_BACKOFF) => continue,
                }
            }

            // Request peer list immediately after registration.
            let mut discover_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + DISCOVERY_INTERVAL,
                DISCOVERY_INTERVAL,
            );
            discover_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut net_check_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(5),
                Duration::from_secs(5),
            );
            net_check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let stun_every = stun_refresh_interval();
            let mut stun_refresh_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + stun_every,
                stun_every,
            );
            stun_refresh_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut registered = false;
            let mut sync_selector = EndpointSelector::new();
            let mut frame_buf = FrameBuffer::default();
            let rdv_idle_timeout = Duration::from_secs(45);

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            plane.rendezvous_connected.store(false, Ordering::Relaxed);
                            let _ = stream.send_close().await;
                            return;
                        }
                    }
                    _ = net_check_tick.tick() => {
                        let mesh_cidr_v4 = *plane.mesh_cidr_v4.read().await;
                        let mut cur_lan = collect_local_lan_addrs(&udp_sock, mesh_cidr_v4);
                        if let Some(ref pm) = *plane.port_mapping.read().await {
                            if !cur_lan.contains(&pm.external_addr) {
                                cur_lan.push(pm.external_addr);
                            }
                        }
                        if cur_lan != last_lan_addrs {
                            info!(old = ?last_lan_addrs, new = ?cur_lan, "Local network interface addresses changed; re-registering");
                            last_lan_addrs = cur_lan.clone();
                            local_payload.lan_addrs = cur_lan;
                            local_candidates = local_payload.candidate_addrs();
                            notify_active_peers_on_wan_change(
                                &local_node_id,
                                &udp_sock,
                                &plane,
                                &probe_key,
                            )
                            .await;
                            if registered {
                                if send_registration(
                                    &mut stream,
                                    &node_keys,
                                    &bucket_hex,
                                    &ep_key,
                                    &local_payload,
                                ).await.is_err() {
                                    break;
                                }
                                let _ = send_client_msg(
                                    &mut stream,
                                    &ClientMessage::ListNetworkPeers {
                                        network_bucket: bucket_hex.clone(),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    _ = stun_refresh_tick.tick() => {
                        let (new_mapped, new_nat) = probe_stun_via_shared_socket(
                            &udp_sock,
                            &plane.stun_waiters,
                            cfg.rendezvous_addr.ip(),
                            cfg.reflector_ports,
                            STUN_PROBE_TIMEOUT,
                        )
                        .await;
                        *plane.local_nat_type.write().await = new_nat;
                        *plane.local_mapped_addr.write().await = new_mapped;
                        if new_mapped != last_mapped_addr {
                            info!(old = ?last_mapped_addr, new = ?new_mapped, "External mapped address changed; refreshing registration");
                            last_mapped_addr = new_mapped;
                            sync_selector = EndpointSelector::new();
                            local_payload.mapped_addr = new_mapped;
                            local_payload.nat_type = format_nat_type(new_nat);
                            local_candidates = local_payload.candidate_addrs();
                            notify_active_peers_on_wan_change(
                                &local_node_id,
                                &udp_sock,
                                &plane,
                                &probe_key,
                            )
                            .await;
                            if registered {
                                if send_registration(
                                    &mut stream,
                                    &node_keys,
                                    &bucket_hex,
                                    &ep_key,
                                    &local_payload,
                                ).await.is_err() {
                                    break;
                                }
                                let _ = send_client_msg(
                                    &mut stream,
                                    &ClientMessage::ListNetworkPeers {
                                        network_bucket: bucket_hex.clone(),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    pol_ev = policy_rx.recv() => {
                        match pol_ev {
                            Ok(ev) if ev.source == "api" && registered => {
                                let (blob_opt, sig_hex) = if let Some(rdv_sig) = ev.rdv_signature_hex {
                                    (encrypt_json_blob(&ep_key, &ev.signed).ok(), rdv_sig)
                                } else {
                                    (
                                        serde_json::to_string(&ev.signed).ok(),
                                        hex::encode(ev.signed.signature),
                                    )
                                };
                                if let Some(signed_e2ee_blob) = blob_opt {
                                    let put_msg = ClientMessage::PutPolicySnapshot {
                                        network_id: network_id_hex.clone(),
                                        epoch: ev.signed.document.epoch,
                                        signed_e2ee_blob,
                                        root_pubkey_hex: hex::encode(ev.root_pubkey),
                                        signature_hex: sig_hex,
                                    };
                                    if let Err(e) = send_client_msg(&mut stream, &put_msg).await {
                                        debug!(error = %e, "Failed to send PutPolicySnapshot");
                                        break;
                                    }
                                    debug!(epoch = ev.signed.document.epoch, "Sent PutPolicySnapshot to rendezvous server");
                                }
                            }
                            Ok(_) => {}
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => {}
                        }
                    }
                    _ = discover_tick.tick() => {
                        if !registered {
                            continue;
                        }
                        if let Err(e) = send_registration(
                            &mut stream,
                            &node_keys,
                            &bucket_hex,
                            &ep_key,
                            &local_payload,
                        ).await {
                            debug!(error = %e, "Failed to refresh RegisterEndpoints");
                            break;
                        }
                        if let Err(e) = send_client_msg(
                            &mut stream,
                            &ClientMessage::ListNetworkPeers {
                                network_bucket: bucket_hex.clone(),
                            },
                        ).await {
                            debug!(error = %e, "Failed to send ListNetworkPeers");
                            break;
                        }
                        if let Err(e) = send_client_msg(
                            &mut stream,
                            &ClientMessage::GetPolicySnapshot {
                                network_id: network_id_hex.clone(),
                            },
                        ).await {
                            debug!(error = %e, "Failed to send GetPolicySnapshot");
                            break;
                        }
                    }
                    recv_res = tokio::time::timeout(rdv_idle_timeout, stream.recv_data()) => {
                        let recv_res = match recv_res {
                            Ok(r) => r,
                            Err(_) => {
                                warn!("Rendezvous TCP read idle timeout (45s); reconnecting");
                                break;
                            }
                        };
                        match recv_res {
                            Ok(Some(raw)) => {
                                frame_buf.push(&raw);
                                loop {
                                    match frame_buf.try_pop::<ServerMessage>() {
                                        Ok(Some(ServerMessage::Ack)) => {
                                            if !registered {
                                                registered = true;
                                                plane.rendezvous_connected.store(true, Ordering::Relaxed);
                                                let _ = send_client_msg(
                                                    &mut stream,
                                                    &ClientMessage::ListNetworkPeers {
                                                        network_bucket: bucket_hex.clone(),
                                                    },
                                                )
                                                .await;
                                                let _ = send_client_msg(
                                                    &mut stream,
                                                    &ClientMessage::GetPolicySnapshot {
                                                        network_id: network_id_hex.clone(),
                                                    },
                                                )
                                                .await;
                                            }
                                        }
                                        Ok(Some(ServerMessage::NetworkPeers { peers })) => {
                                            handle_discovered_peers(
                                                peers,
                                                &local_node_id,
                                                &local_candidates,
                                                &ep_key,
                                                &mut stream,
                                                &plane,
                                                &mut sync_selector,
                                            )
                                            .await;
                                        }
                                        Ok(Some(ServerMessage::PunchDeliver {
                                            from_node_id,
                                            e2ee_envelope,
                                        })) => {
                                            let Ok(env) = decrypt_json_blob::<PunchEnvelope>(&ep_key, &e2ee_envelope) else {
                                                trace!(from = %from_node_id, "Failed to decrypt PunchDeliver envelope");
                                                continue;
                                            };
                                            let Ok(tok_bytes) = hex::decode(env.probe_token_hex.trim()) else {
                                                continue;
                                            };
                                            let Ok(token): Result<[u8; 16], _> = tok_bytes.try_into() else {
                                                continue;
                                            };
                                            let mut addrs: Vec<SocketAddr> = env
                                                .candidate_addrs
                                                .iter()
                                                .filter_map(|s| s.parse::<SocketAddr>().ok())
                                                .collect();
                                            addrs.sort_by_key(|a| std::cmp::Reverse(EndpointTier::classify(*a).bonus()));
                                            if !addrs.is_empty() {
                                                let genome = plane.active_obf_genome().await;
                                                let mut tmp_selector = EndpointSelector::new();
                                                spray_punch_syn_coordinated(
                                                    &udp_sock,
                                                    &addrs,
                                                    &probe_key,
                                                    &token,
                                                    &mut tmp_selector,
                                                    genome.burst_count,
                                                    genome.iat_jitter_ms,
                                                )
                                                .await;
                                                debug!(
                                                    from = %from_node_id,
                                                    candidates = addrs.len(),
                                                    burst_count = genome.burst_count,
                                                    iat_jitter_ms = genome.iat_jitter_ms,
                                                    "Received PunchDeliver; ran coordinated IP_TTL=2 opener + obfuscated SYN burst"
                                                );
                                            }
                                        }
                                        Ok(Some(ServerMessage::PolicySnapshot {
                                            network_id: snap_net,
                                            epoch,
                                            signed_e2ee_blob,
                                        })) => {
                                            let local_epoch = plane.local_policy_epoch.load(Ordering::Relaxed);
                                            if snap_net == network_id_hex && epoch > local_epoch {
                                                let parsed = decrypt_json_blob::<SignedPolicyDocument>(&ep_key, &signed_e2ee_blob)
                                                    .or_else(|_| serde_json::from_str::<SignedPolicyDocument>(&signed_e2ee_blob).map_err(|e| e.to_string()));
                                                match parsed {
                                                    Ok(doc) => {
                                                        debug!(epoch, local_epoch, "Received newer PolicySnapshot from rendezvous server");
                                                        let _ = plane.inbound_policy_tx.send((doc, "rendezvous".to_string()));
                                                    }
                                                    Err(e) => {
                                                        trace!(epoch, error = %e, "Failed to decode PolicySnapshot payload");
                                                    }
                                                }
                                            }
                                        }
                                        Ok(Some(ServerMessage::StaleEpoch { current_epoch })) => {
                                            debug!(current_epoch, "Rendezvous server rejected stale PutPolicySnapshot");
                                        }
                                        Ok(Some(ServerMessage::Error { message })) => {
                                            warn!(message = %message, "Rendezvous server returned error");
                                        }
                                        Ok(Some(_)) => {}
                                        Ok(None) => break,
                                        Err(e) => {
                                            trace!(error = %e, "Failed to decode rendezvous ServerMessage");
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(None) => {
                                debug!("Rendezvous stream closed; reconnecting");
                                break;
                            }
                            Err(e) => {
                                debug!(error = %e, "Rendezvous recv_data error; reconnecting");
                                break;
                            }
                        }
                    }
                }
            }

            plane.rendezvous_connected.store(false, Ordering::Relaxed);
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(RECONNECT_BACKOFF) => {}
            }
        }
        plane.rendezvous_connected.store(false, Ordering::Relaxed);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parse_nat_type_roundtrips_all_variants() {
        let cases = [
            NatType::Open,
            NatType::FullCone,
            NatType::RestrictedCone,
            NatType::PortRestricted,
            NatType::SymmetricIncremental { stride: 1 },
            NatType::SymmetricIncremental { stride: -2 },
            NatType::SymmetricRandom,
            NatType::Unknown,
        ];
        for nat in cases {
            assert_eq!(parse_nat_type(&format_nat_type(nat)), nat);
        }
        assert_eq!(parse_nat_type("SymmetricIncremental(0)"), NatType::Unknown);
        assert_eq!(parse_nat_type("garbage"), NatType::Unknown);
    }

    #[test]
    fn expand_symmetric_candidates_incremental_predicts_bounded_ports() {
        let base: SocketAddr = "203.0.113.10:40000".parse().unwrap();
        let lan: SocketAddr = "192.168.1.20:40000".parse().unwrap();
        let expanded = expand_symmetric_candidates(
            &[lan, base],
            NatType::SymmetricIncremental { stride: 2 },
            10,
        );
        assert_eq!(expanded[0], lan);
        assert_eq!(expanded[1], base);
        assert_eq!(expanded.len(), 2 + 10);
        for (i, addr) in expanded[2..].iter().enumerate() {
            assert_eq!(addr.ip(), base.ip());
            assert_eq!(addr.port(), 40002 + (i as u16) * 2);
        }

        // Clamps predict_count to 8..=16.
        let low = expand_symmetric_candidates(
            &[base],
            NatType::SymmetricIncremental { stride: 1 },
            2,
        );
        assert_eq!(low.len(), 1 + SYM_PREDICT_PORT_COUNT_MIN);
        let high = expand_symmetric_candidates(
            &[base],
            NatType::SymmetricIncremental { stride: 1 },
            99,
        );
        assert_eq!(high.len(), 1 + SYM_PREDICT_PORT_COUNT_MAX);
    }

    #[test]
    fn expand_symmetric_candidates_infers_stride_from_candidate_ports() {
        let c1: SocketAddr = "198.51.100.5:50000".parse().unwrap();
        let c2: SocketAddr = "198.51.100.5:50003".parse().unwrap();
        let c3: SocketAddr = "198.51.100.5:50006".parse().unwrap();
        let expanded = expand_symmetric_candidates(&[c1, c2, c3], NatType::Unknown, 8);
        assert_eq!(expanded.len(), 3 + 8);
        assert_eq!(expanded[3], "198.51.100.5:50009".parse::<SocketAddr>().unwrap());
        assert_eq!(expanded[10], "198.51.100.5:50030".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn expand_symmetric_candidates_clamps_wrap_and_dedups() {
        let near_max: SocketAddr = "203.0.113.7:65532".parse().unwrap();
        let dup: SocketAddr = "203.0.113.7:65532".parse().unwrap();
        let expanded = expand_symmetric_candidates(
            &[near_max, dup],
            NatType::SymmetricIncremental { stride: 3 },
            10,
        );
        let unique: HashSet<SocketAddr> = expanded.iter().copied().collect();
        assert_eq!(unique.len(), expanded.len(), "no duplicate SocketAddrs");
        for addr in &expanded {
            assert!(addr.port() >= 1, "predicted port must be in 1..=65535");
        }
        assert!(expanded.contains(&"203.0.113.7:65535".parse::<SocketAddr>().unwrap()));
    }

    #[test]
    fn expand_symmetric_candidates_skips_symmetric_random_and_cone() {
        let c1: SocketAddr = "198.51.100.9:50000".parse().unwrap();
        let c2: SocketAddr = "198.51.100.9:50002".parse().unwrap();

        // Explicit SymmetricRandom must NEVER trigger port spraying even if 2 ports look sequential.
        let rand_out = expand_symmetric_candidates(&[c1, c2], NatType::SymmetricRandom, 12);
        assert_eq!(rand_out, vec![c1, c2]);

        // Single-port PortRestricted/FullCone must not expand.
        let cone_out = expand_symmetric_candidates(&[c1], NatType::PortRestricted, 12);
        assert_eq!(cone_out, vec![c1]);
        let full_out = expand_symmetric_candidates(&[c1], NatType::FullCone, 12);
        assert_eq!(full_out, vec![c1]);
    }

    #[test]
    fn lan_physical_incumbent_resists_public_demotion_under_hysteresis() {
        let mut selector = EndpointSelector::new();
        let peer = NodeId::from_bytes([0x11; 32]);
        let lan = PathFitness::evaluate("10.50.121.1:45821".parse().unwrap(), 157, 0);
        let pub_v4 = PathFitness::evaluate("58.247.145.45:45821".parse().unwrap(), 243, 0);
        let cgnat = PathFitness::evaluate("100.84.6.74:45821".parse().unwrap(), 224, 0);

        assert!(matches!(
            selector.evaluate_candidate(peer, false, lan),
            EndpointDecision::Adopted(_)
        ));
        assert!(matches!(
            selector.evaluate_candidate(peer, false, cgnat),
            EndpointDecision::RejectedByHysteresis { .. }
        ));
        assert!(matches!(
            selector.evaluate_candidate(peer, true, pub_v4),
            EndpointDecision::RejectedByHysteresis { .. }
        ));
        assert_eq!(selector.incumbent(&peer).unwrap().endpoint, lan.endpoint);
    }

    #[test]
    fn mark_explored_preserves_fresh_incumbent_during_handshake_grace_then_releases() {
        let mut selector = EndpointSelector::new();
        let peer = NodeId::from_bytes([0x22; 32]);
        let lan = PathFitness::evaluate("192.168.2.1:45821".parse().unwrap(), 40, 0);
        selector.evaluate_candidate(peer, false, lan);

        // Within the 8s handshake grace window, mark_explored must NOT evict the incumbent.
        let adopted_at = *selector.incumbent_adopted_at.get(&peer).unwrap();
        selector.mark_explored(peer, false, adopted_at + Duration::from_secs(3));
        assert_eq!(selector.incumbent(&peer).unwrap().endpoint, lan.endpoint);

        // After the 8s grace window elapses with no active session, allow eviction so public fallback works.
        selector.mark_explored(peer, false, adopted_at + INCUMBENT_HANDSHAKE_GRACE + Duration::from_secs(1));
        assert!(selector.incumbent(&peer).is_none());
    }

    #[test]
    fn clear_incumbent_drops_dead_endpoint_immediately() {
        let mut selector = EndpointSelector::new();
        let peer = NodeId::from_bytes([0x33; 32]);
        let old_pub = PathFitness::evaluate("198.51.100.2:41821".parse().unwrap(), 0, 0);
        let new_pub = PathFitness::evaluate("198.51.100.3:41821".parse().unwrap(), 100, 0);

        selector.evaluate_candidate(peer, false, old_pub);
        // While stale incumbent is present, unmeasured new_pub is rejected by hysteresis.
        assert!(matches!(
            selector.evaluate_candidate(peer, false, new_pub),
            EndpointDecision::RejectedByHysteresis { .. }
        ));
        // After dead-link eviction clears incumbent, new_pub is adopted immediately.
        selector.clear_incumbent(&peer);
        assert!(matches!(
            selector.evaluate_candidate(peer, false, new_pub),
            EndpointDecision::Adopted(_)
        ));
        assert_eq!(selector.incumbent(&peer).unwrap().endpoint, new_pub.endpoint);
    }
}
