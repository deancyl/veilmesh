//! Authenticated StealthTLS rendezvous client with shared-socket STUN probing,
//! zero-knowledge E2EE endpoint discovery, and `VMP1` UDP hole-punching.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use core_identity::invite::network_bucket_id;
use core_identity::{Ipv4Cidr, NetworkId, NodeId, NodeKeyPair};
use core_nat::{
    decode_stun_message, encode_binding_request, encode_punch_probe, NatType, PROBE_KIND_ACK,
    PROBE_KIND_SYN,
};
use core_obfudp::FrameType;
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
use crate::runtime::SharedDataPlane;

const STUN_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(10);
const RECONNECT_BACKOFF: Duration = Duration::from_secs(2);
const REGISTRATION_TTL_SEC: u64 = 120;
const EP_FALLBACK_DOMAIN: &[u8] = b"veilmesh-ep-fallback-v1";

/// Minimum fitness score advantage required to migrate an active session to a new endpoint.
pub const PATH_HYSTERESIS_MARGIN: i64 = 150;

/// Minimum interval before re-exploring paths for a peer that already has a healthy active session.
pub const HEALTHY_REEXPLORE_INTERVAL: Duration = Duration::from_secs(60);

/// Conservative default RTT (ms) used when an inbound probe lacks a matching outbound timestamp.
const DEFAULT_UNMEASURED_RTT_MS: u32 = 100;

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

/// Outcome of evaluating a confirmed `VMP1` probe endpoint against the incumbent.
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
    active_endpoint_score: HashMap<NodeId, PathFitness>,
    probe_sent_at: HashMap<([u8; 16], SocketAddr), Instant>,
}

impl EndpointSelector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when we should send `PunchSync` & `VMP1 SYN` probes for `peer_id`.
    /// Skips re-probing already-healthy peers until `HEALTHY_REEXPLORE_INTERVAL` (60s) elapses.
    pub fn should_explore_peer(
        &self,
        peer_id: &NodeId,
        has_active_session: bool,
        now: Instant,
    ) -> bool {
        if !has_active_session {
            return true;
        }
        match self.last_explored_at.get(peer_id) {
            Some(&last) => now.saturating_duration_since(last) >= HEALTHY_REEXPLORE_INTERVAL,
            None => true,
        }
    }

    /// Record that we just explored `peer_id`. If the peer currently has no active session,
    /// clears any stale incumbent so a fresh reachable path can be adopted immediately.
    pub fn mark_explored(&mut self, peer_id: NodeId, has_active_session: bool, now: Instant) {
        self.last_explored_at.insert(peer_id, now);
        if !has_active_session {
            self.active_endpoint_score.remove(&peer_id);
        }
    }

    /// Record outbound `VMP1 SYN` send timestamp so `VMP1 ACK` measures real RTT.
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

    /// Decide whether to adopt, migrate, refresh, or reject `candidate` using hysteresis.
    pub fn evaluate_candidate(
        &mut self,
        peer_id: NodeId,
        has_active_session: bool,
        candidate: PathFitness,
    ) -> EndpointDecision {
        match self.active_endpoint_score.get(&peer_id).copied() {
            None => {
                self.active_endpoint_score.insert(peer_id, candidate);
                EndpointDecision::Adopted(candidate)
            }
            Some(incumbent) if incumbent.endpoint == candidate.endpoint => {
                self.active_endpoint_score.insert(peer_id, candidate);
                EndpointDecision::RefreshedSameEndpoint(candidate)
            }
            Some(incumbent) => {
                let required_margin = if has_active_session {
                    PATH_HYSTERESIS_MARGIN
                } else {
                    1
                };
                if candidate.score >= incumbent.score.saturating_add(required_margin) {
                    self.active_endpoint_score.insert(peer_id, candidate);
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

fn format_nat_type(nat: NatType) -> String {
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

fn deterministic_pair_token(a: &NodeId, b: &NodeId) -> [u8; 16] {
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

async fn spray_punch_syn(
    udp_sock: &UdpSocket,
    candidates: &[SocketAddr],
    token: &[u8; 16],
    selector: &mut EndpointSelector,
) {
    let syn = encode_punch_probe(PROBE_KIND_SYN, token);
    for &addr in candidates {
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
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    pending_by_token: &mut HashMap<[u8; 16], PendingPunchPeer>,
    selector: &mut EndpointSelector,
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
        let token = deterministic_pair_token(local_node_id, &peer_id);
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
            trace!(
                peer = %peer_id,
                "Peer already has healthy active session; skipping VMP1 re-punch within 60s window"
            );
            continue;
        }
        selector.mark_explored(peer_id, has_active_session, now);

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
        spray_punch_syn(udp_sock, &candidates, &token, selector).await;
        debug!(
            peer = %peer_id,
            candidates = candidates.len(),
            active_session = has_active_session,
            "Sent PunchSync and sprayed VMP1 SYN candidates"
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

    let measured_rtt = selector.measure_probe_rtt_ms(token, confirmed_addr, Instant::now());
    let rtt_ms = measured_rtt.unwrap_or(DEFAULT_UNMEASURED_RTT_MS);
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
                "Hysteresis kept incumbent peer endpoint; ignoring inferior/noisy VMP1 candidate"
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
                "Heuristic VMP1 path selected"
            );
        }
    }
}

/// Spawn the background rendezvous discovery, STUN probing, and `VMP1` punch loop.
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
        let bucket_hex = hex::encode(network_bucket_id(&network_id));
        let local_node_id = node_keys.node_id();
        let x25519_pub_hex = hex::encode(node_keys.x25519_public());
        let mut punch_rx = plane.punch_events_tx.subscribe();
        let mut pending_by_token: HashMap<[u8; 16], PendingPunchPeer> = HashMap::new();
        let mut selector = EndpointSelector::new();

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
            let mesh_cidr_v4 = *plane.mesh_cidr_v4.read().await;
            let lan_addrs = collect_local_lan_addrs(&udp_sock, mesh_cidr_v4);
            let local_payload = EndpointPayload {
                node_id: local_node_id.to_hex(),
                x25519_pub_hex: x25519_pub_hex.clone(),
                lan_addrs,
                mapped_addr,
                nat_type: format_nat_type(nat_type),
            };
            let local_candidates = local_payload.candidate_addrs();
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
            let mut registered = false;
            let mut frame_buf = FrameBuffer::default();

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            plane.rendezvous_connected.store(false, Ordering::Relaxed);
                            let _ = stream.send_close().await;
                            return;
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
                    }
                    recv_res = stream.recv_data() => {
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
                                            }
                                        }
                                        Ok(Some(ServerMessage::NetworkPeers { peers })) => {
                                            handle_discovered_peers(
                                                peers,
                                                &local_node_id,
                                                &local_candidates,
                                                &ep_key,
                                                &mut stream,
                                                &udp_sock,
                                                &plane,
                                                &mut pending_by_token,
                                                &mut selector,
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
                                                spray_punch_syn(&udp_sock, &addrs, &token, &mut selector).await;
                                                debug!(
                                                    from = %from_node_id,
                                                    candidates = addrs.len(),
                                                    "Received PunchDeliver; sprayed VMP1 SYN replies"
                                                );
                                            }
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
