//! Live bidirectional data-plane runtime bridging `TunDevice`, marked `UdpSocket`,
//! `core_obfudp::SessionTable` (v2), and `core_mesh::MeshRouter`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use core_identity::{
    ExitPolicy, Ipv4Cidr, NetworkId, NodeId, PolicyDocument, SignedPolicyDocument, VirtualAddrs,
};
use core_mesh::{ExitResolver, LinkMetrics, MeshRouter, NeighborLink, NodeClass, TopologyLsa};
use core_nat::{
    decode_obf_punch_probe, encode_obf_punch_probe, NatType, OBF_PUNCH_MAX_PAD, PROBE_KIND_ACK,
    PROBE_KIND_SYN, STUN_MAGIC_COOKIE,
};
use core_nat::portmap::PortMapping;
use core_netstack::{MagicDnsRegistry, DEFAULT_MAGIC_DNS_SUFFIX};
use core_obfudp::{
    respond_handshake, EvolutionaryEngine, FitnessSample, FrameType, InitiatorHandshake, ObfConfig,
    ObfGenome, ParetoEvolutionEngine, RelayPacket, SessionTable, UdpHopConfig, UdpHopSchedule,
};
use core_tun::{TunDevice, WindowsExitRouteGuard};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, mpsc, oneshot, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, info, trace, warn};

use crate::config::StaticPeerSpec;
use crate::rendezvous_client::{
    collect_local_lan_addrs, deterministic_pair_token, format_nat_type, parse_nat_type,
    EndpointTier, PathFitness,
};

/// Maximum accepted hop limit for inbound domestic `FrameType::RelayForward` packets.
pub const MAX_RELAY_TTL: u8 = 4;

/// Default hop limit for domestic `FrameType::RelayForward` packets.
pub const DEFAULT_RELAY_TTL: u8 = MAX_RELAY_TTL;

/// Maximum number of neighbor entries accepted from a single `VMTOP1` topology LSA.
pub const MAX_TOPOLOGY_NEIGHBORS: usize = 32;

/// Derive the domain-separated 32-byte key used to authenticate and mask obfuscated
/// UDP hole-punch probes (zero plaintext `VMP1` magic on wire).
pub fn derive_punch_probe_key(
    network_id: &[u8; 32],
    network_key: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veilmesh-obf-punch-v2");
    hasher.update(network_key.unwrap_or(network_id));
    *hasher.finalize().as_bytes()
}

/// Encode a variable-length, high-entropy obfuscated hole-punch probe with random
/// 8-byte nonce and random padding (`0..=OBF_PUNCH_MAX_PAD`).
pub fn build_obf_punch_probe(key: &[u8; 32], kind: u8, token: &[u8; 16]) -> Vec<u8> {
    use rand::RngCore;
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut pad_byte = [0u8; 1];
    rand::rngs::OsRng.fill_bytes(&mut pad_byte);
    let pad_len = (pad_byte[0] as usize) % (OBF_PUNCH_MAX_PAD + 1);
    encode_obf_punch_probe(key, kind, token, &nonce, pad_len)
}

/// Wire prefix for `FrameType::Control` policy gossip payloads (`b"VMPOL1" || json(SignedPolicyDocument)`).
pub const POLICY_GOSSIP_MAGIC: &[u8; 6] = b"VMPOL1";

/// Wire prefix for `FrameType::Control` topology LSA gossip payloads (`b"VMTOP1" || json(TopologyLsa)`).
pub const TOPOLOGY_GOSSIP_MAGIC: &[u8; 6] = b"VMTOP1";

/// Wire prefix for `FrameType::Control` in-band hole-punch coordination payloads (`b"VMPCH1" || json(InbandPunchCoord)`).
pub const INBAND_PUNCH_MAGIC: &[u8; 6] = b"VMPCH1";

/// 9-byte `FrameType::Keepalive` bidirectional Ping/Pong tags (`[tag || tx_mono_us_le]`).
pub const KEEPALIVE_PING_TAG: u8 = 0x01;
pub const KEEPALIVE_PONG_TAG: u8 = 0x02;

/// Default hop limit for flooded `VMTOP1` topology LSAs.
pub const DEFAULT_TOPOLOGY_LSA_HOP_TTL: u8 = 4;

/// Default hop limit for forwarded `VMPCH1` in-band punch coordination frames.
pub const DEFAULT_INBAND_PUNCH_TTL: u8 = 4;

/// Default remote LSA expiry window.
pub const TOPOLOGY_LSA_TTL_SECS: u64 = 45;

/// Default dead-link silence eviction threshold (override with `VEILMESH_DEAD_LINK_SECS`).
pub const DEFAULT_DEAD_LINK_SECS: u64 = 15;

/// Default base backoff for Connect-Fast-Then-Upgrade loop (override with `VEILMESH_UPGRADE_BASE_SECS`).
pub const DEFAULT_UPGRADE_BASE_SECS: u64 = 15;

/// Command sent to the permanent `spawn_punch_coordinator_loop`.
#[derive(Debug, Clone)]
pub enum PunchCoordCmd {
    RegisterAndSpray {
        peer_id: NodeId,
        x25519_pub: [u8; 32],
        token: [u8; 16],
        candidates: Vec<SocketAddr>,
        nat_type: NatType,
    },
}

/// In-band direct-upgrade hole-punch coordination message carried over domestic relay paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InbandPunchCoord {
    pub from: NodeId,
    pub target: NodeId,
    pub from_x25519_pub: [u8; 32],
    pub token: [u8; 16],
    pub candidates: Vec<String>,
    pub nat_type: String,
    pub is_reply: bool,
    pub ttl: u8,
}

/// Encode a `TopologyLsa` into a `FrameType::Control` gossip payload.
pub fn encode_topology_lsa_frame(lsa: &TopologyLsa) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(lsa).ok()?;
    let mut out = Vec::with_capacity(TOPOLOGY_GOSSIP_MAGIC.len() + body.len());
    out.extend_from_slice(TOPOLOGY_GOSSIP_MAGIC);
    out.extend_from_slice(&body);
    Some(out)
}

/// Decode a `FrameType::Control` gossip payload into a `TopologyLsa`.
pub fn decode_topology_lsa_frame(payload: &[u8]) -> Option<TopologyLsa> {
    let rest = payload.strip_prefix(TOPOLOGY_GOSSIP_MAGIC)?;
    serde_json::from_slice(rest).ok()
}

/// Encode an `InbandPunchCoord` into a `FrameType::Control` payload.
pub fn encode_inband_punch_frame(coord: &InbandPunchCoord) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(coord).ok()?;
    let mut out = Vec::with_capacity(INBAND_PUNCH_MAGIC.len() + body.len());
    out.extend_from_slice(INBAND_PUNCH_MAGIC);
    out.extend_from_slice(&body);
    Some(out)
}

/// Decode a `FrameType::Control` payload into an `InbandPunchCoord`.
pub fn decode_inband_punch_frame(payload: &[u8]) -> Option<InbandPunchCoord> {
    let rest = payload.strip_prefix(INBAND_PUNCH_MAGIC)?;
    serde_json::from_slice(rest).ok()
}

/// Tracks received `VMTOP1` topology LSAs for dedupe, flooding, and expiry.
#[derive(Debug, Default)]
pub struct TopologyGossipState {
    pub local_seq: u64,
    pub last_seq: HashMap<NodeId, u64>,
    pub last_seen: HashMap<NodeId, Instant>,
    pub last_lsa: HashMap<NodeId, TopologyLsa>,
    pub last_neighbors: Vec<NeighborLink>,
}

fn dead_link_timeout() -> Duration {
    let secs = std::env::var("VEILMESH_DEAD_LINK_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s >= 1)
        .unwrap_or(DEFAULT_DEAD_LINK_SECS);
    Duration::from_secs(secs)
}

fn upgrade_base_secs() -> u64 {
    std::env::var("VEILMESH_UPGRADE_BASE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s >= 1)
        .unwrap_or(DEFAULT_UPGRADE_BASE_SECS)
}

fn upgrade_backoff_secs(attempt: u32, base_secs: u64) -> u64 {
    let mult = match attempt {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        _ => 20,
    };
    base_secs.saturating_mul(mult).min(300)
}

fn encode_keepalive_probe(tag: u8, mono_us: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = tag;
    out[1..9].copy_from_slice(&mono_us.to_le_bytes());
    out
}

fn decode_keepalive_probe(payload: &[u8]) -> Option<(u8, u64)> {
    if payload.len() != 9 {
        return None;
    }
    let tag = payload[0];
    if tag != KEEPALIVE_PING_TAG && tag != KEEPALIVE_PONG_TAG {
        return None;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&payload[1..9]);
    Some((tag, u64::from_le_bytes(bytes)))
}

/// Broadcast event emitted when the local node accepts a new `SignedPolicyDocument`.
#[derive(Debug, Clone)]
pub struct PolicySyncEvent {
    pub signed: SignedPolicyDocument,
    pub source: String,
    pub root_pubkey: [u8; 32],
    pub rdv_signature_hex: Option<String>,
}

/// Encode a `SignedPolicyDocument` into a `FrameType::Control` gossip payload.
pub fn encode_policy_gossip_frame(doc: &SignedPolicyDocument) -> Option<Vec<u8>> {
    let body = serde_json::to_vec(doc).ok()?;
    let mut out = Vec::with_capacity(POLICY_GOSSIP_MAGIC.len() + body.len());
    out.extend_from_slice(POLICY_GOSSIP_MAGIC);
    out.extend_from_slice(&body);
    Some(out)
}

/// Decode a `FrameType::Control` gossip payload into a `SignedPolicyDocument`.
pub fn decode_policy_gossip_frame(payload: &[u8]) -> Option<SignedPolicyDocument> {
    let rest = payload.strip_prefix(POLICY_GOSSIP_MAGIC)?;
    serde_json::from_slice(rest).ok()
}

/// Interval for pruning expired draining rekey slots from `SessionTable`.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// Interval for initiating Noise_IK handshakes toward disconnected static peers.
const HANDSHAKE_INTERVAL: Duration = Duration::from_secs(3);

/// Interval for emitting keepalive Ping frames on active sessions to maintain NAT mappings and measure RTT.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// Interval for broadcasting local `VMTOP1` topology LSAs.
const TOPOLOGY_GOSSIP_INTERVAL: Duration = Duration::from_secs(15);

/// Interval for checking relayed routes for Connect-Fast-Then-Upgrade direct punching.
const UPGRADE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// TTL for pending outbound handshake state awaiting a matching `H2` response.
const PENDING_HANDSHAKE_TTL: Duration = Duration::from_secs(15);

/// Upper bound (ms) on inter-arrival micro-jitter during handshake preamble emission
/// so the pump loop never stalls under extreme evolved genomes.
pub const MAX_RUNTIME_JITTER_MS: u64 = 40;

/// Number of `FitnessSample` observations buffered before advancing one evolution generation.
pub const EVOLUTION_SAMPLE_BATCH: usize = 4;

/// Format the canonical MagicDNS name (`<short_id>.vm.local`) for a node ID.
pub fn peer_magic_dns_name(node_id: &NodeId) -> String {
    let hex_id = node_id.to_hex();
    let short = &hex_id[..hex_id.len().min(8)];
    format!("{short}.{DEFAULT_MAGIC_DNS_SUFFIX}")
}

/// In-flight Noise_IK initiator handshake awaiting responder `H2`.
pub struct PendingHandshake {
    pub peer_node_id: NodeId,
    pub peer_x25519_pub: [u8; 32],
    pub peer_addr: SocketAddr,
    pub handshake: InitiatorHandshake,
    pub created_at: Instant,
}

/// Snapshot of live data-plane counters exposed by `GET /api/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeMetricsSnapshot {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub relayed_packets: u64,
    pub roamed_events: u64,
    pub relay_refused: u64,
    pub acl_denied_packets: u64,
    pub lan_discovered_peers: u64,
    pub active_sessions: usize,
    pub rtt_ewma_ms: u32,
}

/// Lock-free atomic metrics shared between `DaemonRuntime` and `DaemonState`.
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub relayed_packets: AtomicU64,
    pub roamed_events: AtomicU64,
    pub relay_refused: AtomicU64,
    pub acl_denied_packets: AtomicU64,
    pub lan_discovered_peers: AtomicU64,
    pub active_sessions: AtomicUsize,
    pub rtt_ewma_ms: AtomicU32,
}

impl RuntimeMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> RuntimeMetricsSnapshot {
        RuntimeMetricsSnapshot {
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            relayed_packets: self.relayed_packets.load(Ordering::Relaxed),
            roamed_events: self.roamed_events.load(Ordering::Relaxed),
            relay_refused: self.relay_refused.load(Ordering::Relaxed),
            acl_denied_packets: self.acl_denied_packets.load(Ordering::Relaxed),
            lan_discovered_peers: self.lan_discovered_peers.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            rtt_ewma_ms: self.rtt_ewma_ms.load(Ordering::Relaxed),
        }
    }
}

/// Extract source IP address from a raw IPv4 or IPv6 L3 packet.
pub fn extract_source_ip(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Extract TCP or UDP destination port from an IPv4 packet.
/// Returns `0` for non-IPv4, ICMP/other protocols, or malformed/truncated packets.
pub fn extract_ipv4_dst_port(pkt: &[u8]) -> u16 {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return 0;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 4 {
        return 0;
    }
    match pkt[9] {
        // TCP (6) or UDP (17): dst port is bytes [2..4] of L4 header.
        6 | 17 => u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
        _ => 0,
    }
}

/// Extract destination IP address from a raw IPv4 or IPv6 L3 packet.
pub fn extract_destination_ip(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Snapshot of dynamic domestic peer relay status exposed by `GET /api/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerRelayStatusSnapshot {
    pub enabled: bool,
    pub max_rtt_ms: u32,
    pub active_relays: Vec<String>,
    pub relayed_packets: u64,
}

/// Snapshot of time-sliced `udphop` port-hopping state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpHopStatusSnapshot {
    pub enabled: bool,
    pub port_start: u16,
    pub port_end: u16,
    pub interval_secs: u64,
    pub current_port: u16,
    pub next_hop_in_secs: u64,
}

/// Shared live data-plane state referenced simultaneously by `DaemonState` (control plane)
/// and `DaemonRuntime` (TUN <-> ObfUDP pump loop) so policy hot-updates take effect immediately.
#[derive(Clone)]
pub struct SharedDataPlane {
    pub sessions: Arc<Mutex<SessionTable>>,
    pub router: Arc<RwLock<MeshRouter>>,
    pub exit_resolver: Arc<RwLock<ExitResolver>>,
    pub ip_to_node: Arc<RwLock<HashMap<IpAddr, NodeId>>>,
    pub revoked_nodes: Arc<RwLock<BTreeSet<String>>>,
    pub metrics: Arc<RuntimeMetrics>,
    pub static_peers: Arc<RwLock<HashMap<[u8; 32], StaticPeerSpec>>>,
    pub known_peers: Arc<RwLock<HashMap<[u8; 32], StaticPeerSpec>>>,
    pub stun_waiters: Arc<Mutex<HashMap<[u8; 12], oneshot::Sender<Vec<u8>>>>>,
    pub punch_events_tx: broadcast::Sender<(SocketAddr, [u8; 16], u8)>,
    pub pending_handshakes: Arc<Mutex<Vec<PendingHandshake>>>,
    pub local_x25519_secret: Arc<RwLock<[u8; 32]>>,
    pub network_psk: Arc<RwLock<[u8; 32]>>,
    pub punch_network_key: Arc<RwLock<Option<[u8; 32]>>>,
    pub mesh_cidr_v4: Arc<RwLock<Ipv4Cidr>>,
    pub peer_endpoints: Arc<RwLock<HashMap<NodeId, PathFitness>>>,
    pub rendezvous_connected: Arc<AtomicBool>,
    pub exit_route_guard: Arc<Mutex<Option<WindowsExitRouteGuard>>>,
    pub policy_broadcast_tx: broadcast::Sender<PolicySyncEvent>,
    pub inbound_policy_tx: broadcast::Sender<(SignedPolicyDocument, String)>,
    pub local_policy_epoch: Arc<AtomicU64>,
    pub evolution_engine: Arc<Mutex<EvolutionaryEngine>>,
    pub pareto_engine: Arc<Mutex<ParetoEvolutionEngine>>,
    pub active_genome: Arc<RwLock<ObfGenome>>,
    pub evolution_samples: Arc<Mutex<Vec<FitnessSample>>>,
    pub udp_hop: Arc<RwLock<Option<UdpHopSchedule>>>,
    pub magic_dns: Arc<RwLock<MagicDnsRegistry>>,
    pub peer_relay_max_rtt_ms: Arc<AtomicU32>,
    pub node_class: Arc<RwLock<NodeClass>>,
    pub disable_peer_relay: Arc<AtomicBool>,
    pub port_mapping: Arc<RwLock<Option<PortMapping>>>,
    pub discovered_pubkeys: Arc<RwLock<HashMap<[u8; 32], StaticPeerSpec>>>,
    pub punch_cmd_tx: mpsc::Sender<PunchCoordCmd>,
    pub punch_cmd_rx: Arc<Mutex<Option<mpsc::Receiver<PunchCoordCmd>>>>,
    pub local_nat_type: Arc<RwLock<NatType>>,
    pub local_mapped_addr: Arc<RwLock<Option<SocketAddr>>>,
    pub peer_last_seen: Arc<RwLock<HashMap<NodeId, Instant>>>,
    pub local_x25519_pub: Arc<RwLock<[u8; 32]>>,
    pub topology_gossip: Arc<Mutex<TopologyGossipState>>,
    pub current_policy: Arc<RwLock<Option<PolicyDocument>>>,
}

impl SharedDataPlane {
    pub fn new(local_node_id: NodeId, network_id: NetworkId, virtual_addrs: VirtualAddrs) -> Self {
        Self::new_with_config(
            local_node_id,
            network_id,
            virtual_addrs,
            [0u8; 32],
            Ipv4Cidr::CGNAT,
        )
    }

    pub fn new_with_config(
        local_node_id: NodeId,
        network_id: NetworkId,
        virtual_addrs: VirtualAddrs,
        local_x25519_secret: [u8; 32],
        mesh_cidr_v4: Ipv4Cidr,
    ) -> Self {
        let psk = *network_id.as_bytes();
        let obf_cfg = ObfConfig::derive_from_psk(&psk);
        let mut ip_map = HashMap::new();
        ip_map.insert(IpAddr::V4(virtual_addrs.ipv4), local_node_id);
        ip_map.insert(IpAddr::V6(virtual_addrs.ipv6), local_node_id);

        let mut magic_dns = MagicDnsRegistry::default();
        magic_dns.register(&peer_magic_dns_name(&local_node_id), IpAddr::V4(virtual_addrs.ipv4));

        let mut seed_bytes = [0u8; 8];
        seed_bytes.copy_from_slice(&psk[..8]);
        let evo_seed = u64::from_le_bytes(seed_bytes) ^ 0x564D_4556_4F4C_5633;
        let baseline_genome = ObfGenome::default_baseline();

        let (punch_events_tx, _) = broadcast::channel(64);
        let (policy_broadcast_tx, _) = broadcast::channel(32);
        let (inbound_policy_tx, _) = broadcast::channel(32);
        let (punch_cmd_tx, punch_cmd_rx) = mpsc::channel(128);
        Self {
            sessions: Arc::new(Mutex::new(SessionTable::new(obf_cfg))),
            router: Arc::new(RwLock::new(MeshRouter::new(local_node_id))),
            exit_resolver: Arc::new(RwLock::new(ExitResolver::new(ExitPolicy::default()))),
            ip_to_node: Arc::new(RwLock::new(ip_map)),
            revoked_nodes: Arc::new(RwLock::new(BTreeSet::new())),
            metrics: Arc::new(RuntimeMetrics::new()),
            static_peers: Arc::new(RwLock::new(HashMap::new())),
            known_peers: Arc::new(RwLock::new(HashMap::new())),
            stun_waiters: Arc::new(Mutex::new(HashMap::new())),
            punch_events_tx,
            pending_handshakes: Arc::new(Mutex::new(Vec::new())),
            local_x25519_secret: Arc::new(RwLock::new(local_x25519_secret)),
            network_psk: Arc::new(RwLock::new(psk)),
            punch_network_key: Arc::new(RwLock::new(None)),
            mesh_cidr_v4: Arc::new(RwLock::new(mesh_cidr_v4)),
            peer_endpoints: Arc::new(RwLock::new(HashMap::new())),
            rendezvous_connected: Arc::new(AtomicBool::new(false)),
            exit_route_guard: Arc::new(Mutex::new(None)),
            policy_broadcast_tx,
            inbound_policy_tx,
            local_policy_epoch: Arc::new(AtomicU64::new(0)),
            evolution_engine: Arc::new(Mutex::new(EvolutionaryEngine::new_seeded(evo_seed, 12))),
            pareto_engine: Arc::new(Mutex::new(ParetoEvolutionEngine::new_seeded(
                evo_seed ^ 0x5041_5245_544F_5F32,
                12,
            ))),
            active_genome: Arc::new(RwLock::new(baseline_genome)),
            evolution_samples: Arc::new(Mutex::new(Vec::new())),
            udp_hop: Arc::new(RwLock::new(None)),
            magic_dns: Arc::new(RwLock::new(magic_dns)),
            peer_relay_max_rtt_ms: Arc::new(AtomicU32::new(
                crate::config::DEFAULT_PEER_RELAY_MAX_RTT_MS,
            )),
            node_class: Arc::new(RwLock::new(NodeClass::DomesticPeer)),
            disable_peer_relay: Arc::new(AtomicBool::new(false)),
            port_mapping: Arc::new(RwLock::new(None)),
            discovered_pubkeys: Arc::new(RwLock::new(HashMap::new())),
            punch_cmd_tx,
            punch_cmd_rx: Arc::new(Mutex::new(Some(punch_cmd_rx))),
            local_nat_type: Arc::new(RwLock::new(NatType::Unknown)),
            local_mapped_addr: Arc::new(RwLock::new(None)),
            peer_last_seen: Arc::new(RwLock::new(HashMap::new())),
            local_x25519_pub: Arc::new(RwLock::new([0u8; 32])),
            topology_gossip: Arc::new(Mutex::new(TopologyGossipState::default())),
            current_policy: Arc::new(RwLock::new(None)),
        }
    }

    /// Snapshot of dynamic domestic peer relay configuration, active relays, and relayed counter.
    pub async fn peer_relay_status(&self) -> PeerRelayStatusSnapshot {
        let router = self.router.read().await;
        let enabled = router.is_dynamic_peer_relay_enabled();
        let active_relays = router
            .active_dynamic_relays()
            .into_iter()
            .map(|id| id.to_hex())
            .collect();
        drop(router);
        PeerRelayStatusSnapshot {
            enabled,
            max_rtt_ms: self.peer_relay_max_rtt_ms.load(Ordering::Relaxed),
            active_relays,
            relayed_packets: self.metrics.relayed_packets.load(Ordering::Relaxed),
        }
    }

    /// Return a compact diagnostic summary of the currently active `ObfGenome`.
    pub fn obf_genome_summary(&self) -> String {
        self.active_genome
            .try_read()
            .map(|g| g.summary())
            .unwrap_or_else(|_| ObfGenome::default_baseline().summary())
    }

    /// Read the currently active evolved `ObfGenome`.
    pub async fn active_obf_genome(&self) -> ObfGenome {
        *self.active_genome.read().await
    }

    /// Read the current evolution generation and active `ObfGenome` snapshot.
    pub async fn obf_genome_snapshot(&self) -> (u32, ObfGenome) {
        let gen = self.evolution_engine.lock().await.generation();
        let genome = *self.active_genome.read().await;
        (gen, genome)
    }

    /// Read the current Pareto `ActionTree` snapshot:
    /// `(generation, best_balanced_summary, pareto_front_size)`.
    pub async fn action_tree_snapshot(&self) -> (u32, String, usize) {
        let engine = self.pareto_engine.lock().await;
        let gen = engine.generation();
        let summary = engine.best_balanced().summary();
        let front_size = engine.pareto_front().len();
        (gen, summary, front_size)
    }

    /// Enable, update, or disable the time-sliced `udphop` schedule derived from
    /// the current `network_psk`.
    pub async fn configure_udp_hop(&self, config: Option<UdpHopConfig>) -> Result<(), String> {
        let schedule = match config {
            Some(cfg) => {
                let psk = *self.network_psk.read().await;
                Some(UdpHopSchedule::new(psk, cfg)?)
            }
            None => None,
        };
        let mut slot = self.udp_hop.write().await;
        *slot = schedule;
        Ok(())
    }

    /// Return a synchronous snapshot of current `udphop` scheduling state.
    pub fn udp_hop_status(&self) -> UdpHopStatusSnapshot {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let guard = match self.udp_hop.try_read() {
            Ok(g) => g,
            Err(_) => return UdpHopStatusSnapshot::default(),
        };
        match guard.as_ref() {
            Some(sched) => {
                let cfg = sched.config();
                UdpHopStatusSnapshot {
                    enabled: true,
                    port_start: cfg.port_start,
                    port_end: cfg.port_end,
                    interval_secs: cfg.interval_secs,
                    current_port: sched.active_port_at(now_secs),
                    next_hop_in_secs: sched.seconds_until_next_hop(now_secs),
                }
            }
            None => UdpHopStatusSnapshot::default(),
        }
    }

    /// Return the epoch-aware target `SocketAddr` when `udphop` is enabled.
    /// Leaves `base_addr` unchanged when `udphop` is disabled.
    pub async fn active_hop_target(&self, base_addr: SocketAddr) -> SocketAddr {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.active_hop_target_at(base_addr, now_secs).await
    }

    /// Deterministic variant of `active_hop_target` accepting an explicit Unix timestamp.
    pub async fn active_hop_target_at(&self, base_addr: SocketAddr, unix_secs: u64) -> SocketAddr {
        let guard = self.udp_hop.read().await;
        match guard.as_ref() {
            Some(sched) => SocketAddr::new(base_addr.ip(), sched.active_port_at(unix_secs)),
            None => base_addr,
        }
    }

    /// Build an effective `ObfConfig` by applying the active `ObfGenome` onto a clone
    /// of `base`, preserving `h1..h4` ranges and `header_mask_key`.
    pub async fn effective_obf_config(&self, base: &ObfConfig) -> ObfConfig {
        let mut cfg = base.clone();
        let genome = *self.active_genome.read().await;
        genome.apply_to_obf_config(&mut cfg);
        cfg
    }

    /// Record a live `FitnessSample` from hole-punch / handshake telemetry.
    ///
    /// Once `EVOLUTION_SAMPLE_BATCH` samples accumulate, evaluates and advances
    /// the evolutionary population by one generation, updates `active_genome`,
    /// and applies it to `SessionTable` **only when there are zero active sessions**
    /// (preventing `SessionTable::set_config` from clearing live peers). Active peers
    /// remain uninterrupted while new handshakes immediately adopt the evolved genome.
    pub async fn record_obf_fitness_sample(&self, sample: FitnessSample) {
        let batch = {
            let mut samples = self.evolution_samples.lock().await;
            samples.push(sample);
            if samples.len() < EVOLUTION_SAMPLE_BATCH {
                return;
            }
            std::mem::take(&mut *samples)
        };

        let (generation, best) = {
            let mut engine = self.evolution_engine.lock().await;
            let mut idx = 0usize;
            engine.evaluate_with(|_g| {
                let s = batch[idx % batch.len()];
                idx += 1;
                s
            });
            engine.evolve_generation();
            (engine.generation(), engine.best_genome().clamped())
        };

        {
            let mut pareto = self.pareto_engine.lock().await;
            let mut idx = 0usize;
            pareto.evaluate_and_step(|_tree| {
                let s = batch[idx % batch.len()];
                idx += 1;
                s
            });
        }

        {
            let mut active = self.active_genome.write().await;
            *active = best;
        }

        // Only replace SessionTable's stored config when zero sessions are active,
        // because SessionTable::set_config clears all existing session entries.
        {
            let mut table = self.sessions.lock().await;
            if table.active_session_count() == 0 {
                let mut next_cfg = table.config().clone();
                best.apply_to_obf_config(&mut next_cfg);
                table.set_config(next_cfg);
            }
        }

        debug!(
            generation,
            genome = %best.summary(),
            "Advanced ObfGenome evolution generation from live telemetry"
        );
    }

    /// Register a peer's `<short_id>.vm.local` MagicDNS record.
    pub async fn register_magic_dns_peer(&self, node_id: &NodeId, ipv4: Ipv4Addr) {
        let name = peer_magic_dns_name(node_id);
        let mut dns = self.magic_dns.write().await;
        dns.register(&name, IpAddr::V4(ipv4));
    }
}

/// Live async data-plane runtime owning the TUN <-> ObfUDP v2 pump task.
pub struct DaemonRuntime {
    local_node_id: NodeId,
    local_addr: SocketAddr,
    plane: SharedDataPlane,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl DaemonRuntime {
    pub fn start<T: TunDevice + 'static>(
        tun: T,
        udp_sock: Arc<UdpSocket>,
        local_node_id: NodeId,
        plane: SharedDataPlane,
    ) -> Self {
        let local_addr = udp_sock
            .local_addr()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().expect("valid fallback addr"));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task_plane = plane.clone();
        let task = tokio::spawn(run_pump_loop(
            tun,
            udp_sock,
            local_node_id,
            task_plane,
            shutdown_rx,
        ));

        Self {
            local_node_id,
            local_addr,
            plane,
            shutdown_tx,
            task: Some(task),
        }
    }

    pub fn local_node_id(&self) -> NodeId {
        self.local_node_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn plane(&self) -> &SharedDataPlane {
        &self.plane
    }

    pub fn metrics(&self) -> &Arc<RuntimeMetrics> {
        &self.plane.metrics
    }

    pub fn sessions(&self) -> &Arc<Mutex<SessionTable>> {
        &self.plane.sessions
    }

    pub fn router(&self) -> &Arc<RwLock<MeshRouter>> {
        &self.plane.router
    }

    pub fn exit_resolver(&self) -> &Arc<RwLock<ExitResolver>> {
        &self.plane.exit_resolver
    }

    pub fn ip_to_node(&self) -> &Arc<RwLock<HashMap<IpAddr, NodeId>>> {
        &self.plane.ip_to_node
    }

    pub fn revoked_nodes(&self) -> &Arc<RwLock<BTreeSet<String>>> {
        &self.plane.revoked_nodes
    }

    /// Gracefully stop the background pump task and wait for clean exit (zero orphan tasks).
    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for DaemonRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_pump_loop<T: TunDevice + 'static>(
    mut tun: T,
    udp_sock: Arc<UdpSocket>,
    local_node_id: NodeId,
    plane: SharedDataPlane,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let buf_len = tun.mtu().max(2048);
    let mut tun_buf = vec![0u8; buf_len];
    let mut udp_buf = vec![0u8; 65536];
    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut handshake_tick = tokio::time::interval(HANDSHAKE_INTERVAL);
    handshake_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut keepalive_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + KEEPALIVE_INTERVAL,
        KEEPALIVE_INTERVAL,
    );
    keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut topology_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + TOPOLOGY_GOSSIP_INTERVAL,
        TOPOLOGY_GOSSIP_INTERVAL,
    );
    topology_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut upgrade_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + UPGRADE_CHECK_INTERVAL,
        UPGRADE_CHECK_INTERVAL,
    );
    upgrade_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mono_epoch = Instant::now();
    let dead_link_dur = dead_link_timeout();
    let upg_base = upgrade_base_secs();
    let mut upgrade_state: HashMap<NodeId, (u32, Instant)> = HashMap::new();

    let mut policy_rx = plane.policy_broadcast_tx.subscribe();
    let mut last_gossiped_epoch: u64 = 0;

    {
        let table = plane.sessions.lock().await;
        plane
            .metrics
            .active_sessions
            .store(table.active_session_count(), Ordering::Relaxed);
    }

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = prune_tick.tick() => {
                let mut table = plane.sessions.lock().await;
                let pruned = table.prune_expired();
                if pruned > 0 {
                    debug!(pruned, "Pruned expired draining ObfUDP session slots");
                }
                plane
                    .metrics
                    .active_sessions
                    .store(table.active_session_count(), Ordering::Relaxed);
                drop(table);

                let now = Instant::now();
                let mut pending = plane.pending_handshakes.lock().await;
                pending.retain(|p| now.duration_since(p.created_at) < PENDING_HANDSHAKE_TTL);
                drop(pending);

                // Dead-link eviction after dead_link_dur silence (atomic cleanup + emit fresh VMTOP1).
                let evicted = evict_dead_links(local_node_id, &plane, dead_link_dur, now).await;
                // Expire remote LSAs older than TOPOLOGY_LSA_TTL_SECS.
                expire_stale_lsas(&plane, now).await;

                if !evicted.is_empty() {
                    broadcast_local_topology_lsa(local_node_id, &udp_sock, &plane, true).await;
                }

                let max_rtt_ms = plane.peer_relay_max_rtt_ms.load(Ordering::Relaxed);
                plane
                    .router
                    .write()
                    .await
                    .promote_dynamic_relays(max_rtt_ms, 15.0);
            }
            _ = handshake_tick.tick() => {
                initiate_missing_peer_handshakes(local_node_id, &udp_sock, &plane).await;
            }
            _ = keepalive_tick.tick() => {
                send_active_keepalives(&udp_sock, &plane, mono_epoch).await;
            }
            _ = topology_tick.tick() => {
                broadcast_local_topology_lsa(local_node_id, &udp_sock, &plane, false).await;
            }
            _ = upgrade_tick.tick() => {
                run_direct_upgrade_tick(
                    local_node_id,
                    &udp_sock,
                    &plane,
                    &mut upgrade_state,
                    upg_base,
                )
                .await;
            }
            ev = policy_rx.recv() => {
                match ev {
                    Ok(policy_ev) => {
                        let epoch = policy_ev.signed.document.epoch;
                        if epoch > last_gossiped_epoch {
                            last_gossiped_epoch = epoch;
                            gossip_policy_to_active_peers(&udp_sock, &plane, &policy_ev.signed).await;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => {}
                }
            }
            tun_res = tun.read_packet(&mut tun_buf) => {
                match tun_res {
                    Ok(n) if n > 0 => {
                        let pkt = &tun_buf[..n];
                        handle_tun_outbound(
                            pkt,
                            local_node_id,
                            &udp_sock,
                            &plane,
                        ).await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!(error = %e, "TUN read ended; exiting DaemonRuntime pump loop");
                        break;
                    }
                }
            }
            udp_res = udp_sock.recv_from(&mut udp_buf) => {
                match udp_res {
                    Ok((n, src_addr)) if n > 0 => {
                        handle_udp_inbound(
                            &udp_buf[..n],
                            src_addr,
                            local_node_id,
                            &mut tun,
                            &udp_sock,
                            &plane,
                            mono_epoch,
                        ).await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(error = %e, "UDP recv_from error in DaemonRuntime pump loop");
                    }
                }
            }
        }
    }

    let _ = tun.shutdown().await;
}

async fn initiate_missing_peer_handshakes(
    _local_node_id: NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
) {
    let peers: Vec<StaticPeerSpec> = {
        let map = plane.known_peers.read().await;
        map.values().cloned().collect()
    };
    if peers.is_empty() {
        return;
    }

    let psk = *plane.network_psk.read().await;
    let s_i_secret = *plane.local_x25519_secret.read().await;

    for peer in peers {
        let (needs_hs, base_cfg, sender_idx) = {
            let mut table = plane.sessions.lock().await;
            let active = table.active_receiver_index(peer.node_id.as_bytes()).is_some();
            if active {
                (false, table.config().clone(), 0)
            } else {
                let idx = table.allocate_index();
                (true, table.config().clone(), idx)
            }
        };
        if !needs_hs {
            continue;
        }

        let obf_cfg = plane.effective_obf_config(&base_cfg).await;
        let jitter_cap_ms = u64::from(obf_cfg.iat_jitter_ms).min(MAX_RUNTIME_JITTER_MS);

        // Emit USENIX'23 compliant low-entropy protocol-mimic preamble packets before H1.
        for junk in obf_cfg.generate_junk_packets() {
            if let Err(e) = udp_sock.send_to(&junk, peer.addr).await {
                trace!(error = %e, peer_addr = %peer.addr, "Failed to send ObfUDP preamble packet");
            }
            if jitter_cap_ms > 0 {
                let mut r = [0u8; 1];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut r);
                let step_ms = u64::from(r[0]) % (jitter_cap_ms + 1);
                if step_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(step_ms)).await;
                }
            }
        }

        let (handshake, msg1) = match InitiatorHandshake::initiate(
            obf_cfg,
            psk,
            s_i_secret,
            peer.x25519_pub,
            sender_idx,
        ) {
            Ok(pair) => pair,
            Err(e) => {
                trace!(error = %e, peer = %peer.node_id, "Failed to initiate Noise_IK handshake");
                continue;
            }
        };

        {
            let mut pending = plane.pending_handshakes.lock().await;
            pending.retain(|p| p.peer_x25519_pub != peer.x25519_pub);
            pending.push(PendingHandshake {
                peer_node_id: peer.node_id,
                peer_x25519_pub: peer.x25519_pub,
                peer_addr: peer.addr,
                handshake,
                created_at: Instant::now(),
            });
        }

        if let Err(e) = udp_sock.send_to(&msg1, peer.addr).await {
            trace!(error = %e, peer_addr = %peer.addr, "Failed to send ObfUDP H1 handshake");
        } else {
            let genome = plane.obf_genome_summary();
            debug!(peer = %peer.node_id, peer_addr = %peer.addr, genome = %genome, "Sent ObfUDP Noise_IK H1 handshake");
        }
    }
}

async fn resolve_peer_send_addr(
    plane: &SharedDataPlane,
    peer_id: NodeId,
    session_addr: SocketAddr,
) -> SocketAddr {
    let base = {
        let endpoints = plane.peer_endpoints.read().await;
        endpoints
            .get(&peer_id)
            .map(|pf| pf.endpoint)
            .unwrap_or(session_addr)
    };
    plane.active_hop_target(base).await
}

async fn check_group_acl_allowed(
    plane: &SharedDataPlane,
    src: &NodeId,
    dst: &NodeId,
    pkt: &[u8],
) -> bool {
    let policy = plane.current_policy.read().await;
    let Some(doc) = policy.as_ref() else {
        return true;
    };
    if doc.group_acls.is_empty() {
        return true;
    }
    let dst_port = extract_ipv4_dst_port(pkt);
    if doc.evaluate_group_acl(src, dst, dst_port) == "deny" {
        plane
            .metrics
            .acl_denied_packets
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            src = %src,
            dst = %dst,
            dst_port,
            "Dropped packet denied by GroupAclRule"
        );
        return false;
    }
    true
}

async fn gossip_policy_to_active_peers(
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    signed: &SignedPolicyDocument,
) {
    let Some(control_payload) = encode_policy_gossip_frame(signed) else {
        trace!(epoch = signed.document.epoch, "Failed to encode policy gossip Control frame");
        return;
    };
    let peer_ids: Vec<[u8; 32]> = {
        let map = plane.known_peers.read().await;
        map.values().map(|p| *p.node_id.as_bytes()).collect()
    };
    let mut sent = 0usize;
    for peer_id in peer_ids {
        let frame_res = {
            let mut table = plane.sessions.lock().await;
            if table.active_receiver_index(&peer_id).is_none() {
                continue;
            }
            table.encrypt_for_peer(&peer_id, FrameType::Control, &control_payload)
        };
        if let Ok((addr, frame)) = frame_res {
            let send_addr = resolve_peer_send_addr(plane, NodeId::from_bytes(peer_id), addr).await;
            if udp_sock.send_to(&frame, send_addr).await.is_ok() {
                sent += 1;
            }
        }
    }
    if sent > 0 {
        debug!(epoch = signed.document.epoch, peers = sent, "Gossiped policy via ObfUDP Control frame");
    }
}

async fn send_active_keepalives(udp_sock: &UdpSocket, plane: &SharedDataPlane, mono_epoch: Instant) {
    let peer_ids: Vec<[u8; 32]> = {
        let map = plane.known_peers.read().await;
        map.values().map(|p| *p.node_id.as_bytes()).collect()
    };
    if peer_ids.is_empty() {
        return;
    }

    let now_us = mono_epoch.elapsed().as_micros().min(u64::MAX as u128) as u64;
    let ping_payload = encode_keepalive_probe(KEEPALIVE_PING_TAG, now_us);

    for peer_id in peer_ids {
        let frame_res = {
            let mut table = plane.sessions.lock().await;
            if table.active_receiver_index(&peer_id).is_none() {
                continue;
            }
            table.encrypt_for_peer(&peer_id, FrameType::Keepalive, &ping_payload)
        };
        if let Ok((addr, frame)) = frame_res {
            let send_addr = resolve_peer_send_addr(plane, NodeId::from_bytes(peer_id), addr).await;
            let _ = udp_sock.send_to(&frame, send_addr).await;
        }
    }
}

async fn is_relay_forwarding_allowed(plane: &SharedDataPlane) -> bool {
    let class = *plane.node_class.read().await;
    let disable = plane.disable_peer_relay.load(Ordering::Relaxed);
    match class {
        NodeClass::OverseasRendezvous => false,
        NodeClass::DomesticPeer if disable => false,
        _ => true,
    }
}

async fn register_discovered_node(
    plane: &SharedDataPlane,
    node_id: NodeId,
    x25519_pub: [u8; 32],
    hint_addr: Option<SocketAddr>,
) {
    let revoked = {
        let r = plane.revoked_nodes.read().await;
        r.contains(&node_id.to_hex())
    };
    if revoked {
        return;
    }
    let psk = *plane.network_psk.read().await;
    let net_id = NetworkId(psk);
    let cidr = *plane.mesh_cidr_v4.read().await;
    let addrs = VirtualAddrs::derive_in_cidr(&net_id, &node_id, cidr);
    {
        let mut ip_map = plane.ip_to_node.write().await;
        ip_map.insert(IpAddr::V4(addrs.ipv4), node_id);
        ip_map.insert(IpAddr::V6(addrs.ipv6), node_id);
    }
    plane.register_magic_dns_peer(&node_id, addrs.ipv4).await;
    let addr = hint_addr.unwrap_or_else(|| "0.0.0.0:0".parse().expect("valid zero addr"));
    let mut disc = plane.discovered_pubkeys.write().await;
    disc.entry(x25519_pub)
        .and_modify(|existing| {
            if existing.addr.port() == 0 && addr.port() != 0 {
                existing.addr = addr;
            }
        })
        .or_insert(StaticPeerSpec {
            node_id,
            x25519_pub,
            addr,
        });
}

async fn build_local_candidates(udp_sock: &UdpSocket, plane: &SharedDataPlane) -> Vec<String> {
    let mesh_cidr_v4 = *plane.mesh_cidr_v4.read().await;
    let mut addrs = collect_local_lan_addrs(udp_sock, mesh_cidr_v4);
    if let Some(mapped) = *plane.local_mapped_addr.read().await {
        if !addrs.contains(&mapped) {
            addrs.push(mapped);
        }
    }
    if let Some(ref pm) = *plane.port_mapping.read().await {
        if !addrs.contains(&pm.external_addr) {
            addrs.push(pm.external_addr);
        }
    }
    addrs.sort_by_key(|a| std::cmp::Reverse(EndpointTier::classify(*a).bonus()));
    addrs.into_iter().map(|a| a.to_string()).collect()
}

async fn collect_local_neighbor_links(
    local_node_id: NodeId,
    plane: &SharedDataPlane,
) -> Vec<NeighborLink> {
    let known: Vec<StaticPeerSpec> = {
        let map = plane.known_peers.read().await;
        map.values().cloned().collect()
    };
    let active_ids: Vec<StaticPeerSpec> = {
        let table = plane.sessions.lock().await;
        known
            .into_iter()
            .filter(|p| table.active_receiver_index(p.node_id.as_bytes()).is_some())
            .collect()
    };
    let router = plane.router.read().await;
    let mut out = Vec::with_capacity(active_ids.len());
    for peer in active_ids {
        let stats = router
            .link_stats(&local_node_id, &peer.node_id)
            .or_else(|| router.link_stats(&peer.node_id, &local_node_id));
        let (rtt_ms, loss_bps) = stats
            .map(|s| (s.rtt_ewma_ms(), s.loss_bps()))
            .unwrap_or((0, 0));
        out.push(NeighborLink {
            node_id: peer.node_id,
            x25519_pub: peer.x25519_pub,
            rtt_ms,
            loss_bps,
        });
    }
    out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    out
}

/// Broadcast a local `VMTOP1` topology LSA to all active peers.
/// When `force` is false, broadcasts periodically; when neighbor list changes, increments `seq`.
pub async fn broadcast_local_topology_lsa(
    local_node_id: NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    force: bool,
) {
    let neighbors = collect_local_neighbor_links(local_node_id, plane).await;
    let node_class = *plane.node_class.read().await;
    let disable_relay = plane.disable_peer_relay.load(Ordering::Relaxed);
    let can_relay = match node_class {
        NodeClass::OverseasRendezvous => false,
        NodeClass::DomesticPeer => !disable_relay,
        NodeClass::DomesticRelay => true,
    };
    let origin_x25519_pub = *plane.local_x25519_pub.read().await;

    let seq = {
        let mut g = plane.topology_gossip.lock().await;
        let changed = g.last_neighbors != neighbors;
        if !force && !changed && neighbors.is_empty() {
            return;
        }
        g.local_seq = g.local_seq.saturating_add(1);
        g.last_neighbors = neighbors.clone();
        g.local_seq
    };

    let lsa = TopologyLsa {
        origin: local_node_id,
        origin_x25519_pub,
        seq,
        ttl: DEFAULT_TOPOLOGY_LSA_HOP_TTL,
        node_class,
        can_relay,
        neighbors,
    };
    let Some(payload) = encode_topology_lsa_frame(&lsa) else {
        return;
    };

    let active_peer_ids: Vec<[u8; 32]> = {
        let map = plane.known_peers.read().await;
        map.values().map(|p| *p.node_id.as_bytes()).collect()
    };
    for peer_id in active_peer_ids {
        let frame_res = {
            let mut table = plane.sessions.lock().await;
            if table.active_receiver_index(&peer_id).is_none() {
                continue;
            }
            table.encrypt_for_peer(&peer_id, FrameType::Control, &payload)
        };
        if let Ok((addr, frame)) = frame_res {
            let send_addr = resolve_peer_send_addr(plane, NodeId::from_bytes(peer_id), addr).await;
            let _ = udp_sock.send_to(&frame, send_addr).await;
        }
    }
}

async fn flood_topology_lsa(
    lsa: &TopologyLsa,
    exclude_peer: NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
) {
    if lsa.ttl <= 1 {
        return;
    }
    let mut forwarded = lsa.clone();
    forwarded.ttl = forwarded.ttl.saturating_sub(1);
    let Some(payload) = encode_topology_lsa_frame(&forwarded) else {
        return;
    };
    let peer_ids: Vec<[u8; 32]> = {
        let map = plane.known_peers.read().await;
        map.values()
            .filter(|p| p.node_id != exclude_peer && p.node_id != lsa.origin)
            .map(|p| *p.node_id.as_bytes())
            .collect()
    };
    for peer_id in peer_ids {
        let frame_res = {
            let mut table = plane.sessions.lock().await;
            if table.active_receiver_index(&peer_id).is_none() {
                continue;
            }
            table.encrypt_for_peer(&peer_id, FrameType::Control, &payload)
        };
        if let Ok((addr, frame)) = frame_res {
            let send_addr = resolve_peer_send_addr(plane, NodeId::from_bytes(peer_id), addr).await;
            let _ = udp_sock.send_to(&frame, send_addr).await;
        }
    }
}

async fn evict_dead_links(
    local_node_id: NodeId,
    plane: &SharedDataPlane,
    timeout: Duration,
    now: Instant,
) -> Vec<NodeId> {
    let stale_peers: Vec<NodeId> = {
        let seen = plane.peer_last_seen.read().await;
        seen.iter()
            .filter(|(_, ts)| now.saturating_duration_since(**ts) >= timeout)
            .map(|(id, _)| *id)
            .collect()
    };
    if stale_peers.is_empty() {
        return Vec::new();
    }
    for peer in &stale_peers {
        {
            let mut r = plane.router.write().await;
            r.remove_link(&local_node_id, peer);
            r.remove_link(peer, &local_node_id);
        }
        {
            let mut table = plane.sessions.lock().await;
            table.remove_peer(peer.as_bytes());
            plane
                .metrics
                .active_sessions
                .store(table.active_session_count(), Ordering::Relaxed);
        }
        plane.peer_endpoints.write().await.remove(peer);
        plane.peer_last_seen.write().await.remove(peer);
        // When rendezvous is active, drop the evicted peer from known_peers so periodic
        // H1 handshake retries do not keep refreshing stale Linux nf_conntrack entries
        // and defeat FAILED_PUNCH_BACKOFF; the punch coordinator re-adds it on confirm.
        if plane.rendezvous_connected.load(Ordering::Relaxed) {
            plane.known_peers.write().await.retain(|_, s| s.node_id != *peer);
        }
        info!(peer = %peer, "Evicted dead link after silence timeout");
    }
    stale_peers
}

async fn expire_stale_lsas(plane: &SharedDataPlane, now: Instant) {
    let ttl = Duration::from_secs(TOPOLOGY_LSA_TTL_SECS);
    let expired: Vec<(NodeId, TopologyLsa)> = {
        let mut g = plane.topology_gossip.lock().await;
        let ids: Vec<NodeId> = g
            .last_seen
            .iter()
            .filter(|(_, ts)| now.saturating_duration_since(**ts) >= ttl)
            .map(|(id, _)| *id)
            .collect();
        let mut removed = Vec::new();
        for id in ids {
            g.last_seen.remove(&id);
            if let Some(lsa) = g.last_lsa.remove(&id) {
                removed.push((id, lsa));
            }
        }
        removed
    };
    if expired.is_empty() {
        return;
    }
    let mut r = plane.router.write().await;
    for (origin, lsa) in expired {
        for n in &lsa.neighbors {
            r.remove_link(&origin, &n.node_id);
            r.remove_link(&n.node_id, &origin);
        }
    }
}

async fn send_inband_punch_coord(
    next_hop: NodeId,
    coord: &InbandPunchCoord,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
) {
    let Some(payload) = encode_inband_punch_frame(coord) else {
        return;
    };
    let frame_res = {
        let mut table = plane.sessions.lock().await;
        table.encrypt_for_peer(next_hop.as_bytes(), FrameType::Control, &payload)
    };
    if let Ok((addr, frame)) = frame_res {
        let send_addr = resolve_peer_send_addr(plane, next_hop, addr).await;
        let _ = udp_sock.send_to(&frame, send_addr).await;
    }
}

async fn run_direct_upgrade_tick(
    local_node_id: NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    upgrade_state: &mut HashMap<NodeId, (u32, Instant)>,
    base_secs: u64,
) {
    let candidate_peers: Vec<(NodeId, [u8; 32])> = {
        let mut map: HashMap<NodeId, [u8; 32]> = HashMap::new();
        for p in plane.known_peers.read().await.values() {
            map.insert(p.node_id, p.x25519_pub);
        }
        for p in plane.discovered_pubkeys.read().await.values() {
            map.entry(p.node_id).or_insert(p.x25519_pub);
        }
        map.into_iter().collect()
    };
    if candidate_peers.is_empty() {
        return;
    }

    let now = Instant::now();
    let mut local_candidates: Option<Vec<String>> = None;
    let local_x25519_pub = *plane.local_x25519_pub.read().await;
    let local_nat = format_nat_type(*plane.local_nat_type.read().await);

    for (peer_id, _peer_pub) in candidate_peers {
        if peer_id == local_node_id {
            continue;
        }
        let route = {
            let r = plane.router.read().await;
            r.select_domestic_path(&peer_id, false)
        };
        let Some(route) = route else {
            continue;
        };
        if !route.via_relay {
            upgrade_state.remove(&peer_id);
            continue;
        }
        if let Some((attempt, last_sent)) = upgrade_state.get(&peer_id).copied() {
            let wait = Duration::from_secs(upgrade_backoff_secs(attempt, base_secs));
            if now.saturating_duration_since(last_sent) < wait {
                continue;
            }
        }
        let cands = match local_candidates.as_ref() {
            Some(c) => c.clone(),
            None => {
                let c = build_local_candidates(udp_sock, plane).await;
                local_candidates = Some(c.clone());
                c
            }
        };
        let token = deterministic_pair_token(&local_node_id, &peer_id);
        let coord = InbandPunchCoord {
            from: local_node_id,
            target: peer_id,
            from_x25519_pub: local_x25519_pub,
            token,
            candidates: cands,
            nat_type: local_nat.clone(),
            is_reply: false,
            ttl: DEFAULT_INBAND_PUNCH_TTL,
        };
        send_inband_punch_coord(route.next_hop, &coord, udp_sock, plane).await;
        let next_attempt = upgrade_state.get(&peer_id).map(|(a, _)| a + 1).unwrap_or(1);
        upgrade_state.insert(peer_id, (next_attempt, now));
        debug!(
            peer = %peer_id,
            via = %route.next_hop,
            attempt = next_attempt,
            "Sent VMPCH1 in-band direct-upgrade coordination over relay"
        );
    }
}

async fn register_established_peer(
    plane: &SharedDataPlane,
    local_node_id: NodeId,
    peer_node_id: NodeId,
    peer_addr: SocketAddr,
    session: core_obfudp::TransportSession,
) {
    let psk = *plane.network_psk.read().await;
    let net_id = NetworkId(psk);
    let cidr = *plane.mesh_cidr_v4.read().await;
    let peer_addrs = VirtualAddrs::derive_in_cidr(&net_id, &peer_node_id, cidr);

    {
        let mut table = plane.sessions.lock().await;
        table.insert_session(*peer_node_id.as_bytes(), peer_addr, session);
        plane
            .metrics
            .active_sessions
            .store(table.active_session_count(), Ordering::Relaxed);
    }
    {
        let mut ip_map = plane.ip_to_node.write().await;
        ip_map.insert(IpAddr::V4(peer_addrs.ipv4), peer_node_id);
        ip_map.insert(IpAddr::V6(peer_addrs.ipv6), peer_node_id);
    }
    plane
        .register_magic_dns_peer(&peer_node_id, peer_addrs.ipv4)
        .await;
    {
        let mut r = plane.router.write().await;
        r.upsert_bidirectional_link(local_node_id, peer_node_id, LinkMetrics::direct(0));
        r.record_link_received(peer_node_id, local_node_id, true, None);
    }
    {
        let mut seen = plane.peer_last_seen.write().await;
        seen.insert(peer_node_id, Instant::now());
    }
    {
        let mut ep_map = plane.peer_endpoints.write().await;
        ep_map
            .entry(peer_node_id)
            .or_insert_with(|| PathFitness::evaluate(peer_addr, 0, 0));
    }
    info!(
        peer = %peer_node_id,
        peer_addr = %peer_addr,
        peer_ipv4 = %peer_addrs.ipv4,
        "ObfUDP Noise_IK session established and registered"
    );
}

async fn handle_tun_outbound(
    pkt: &[u8],
    local_node_id: NodeId,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
) {
    let Some(dst_ip) = extract_destination_ip(pkt) else {
        trace!(len = pkt.len(), "Dropping non-IP packet from TUN");
        return;
    };

    // Tier 1: Direct Mesh peer IP (`ip_to_node`).
    let direct_dst = {
        let map = plane.ip_to_node.read().await;
        map.get(&dst_ip).copied()
    };

    let dst_node = if let Some(node) = direct_dst {
        if node == local_node_id {
            trace!(%dst_ip, "Dropping TUN packet addressed to local virtual IP");
            return;
        }
        node
    } else {
        // Tier 2: Longest-prefix match in policy `subnet_routes` -> `via_node_id`.
        // Tier 3: Public/default IP -> `ExitResolver::resolve_for_node(&local_node_id)`.
        let revoked = plane.revoked_nodes.read().await;
        let resolver = plane.exit_resolver.read().await;
        match resolver.resolve_for_destination(&local_node_id, &dst_ip, &revoked) {
            Some(resolved) => {
                if resolved.exit_node == local_node_id {
                    trace!(%dst_ip, "Resolved exit/subnet gateway is local node; skipping self-loop");
                    return;
                }
                resolved.exit_node
            }
            None => {
                trace!(%dst_ip, "No peer mapping, subnet route, or active exit node for destination IP");
                return;
            }
        }
    };

    if !check_group_acl_allowed(plane, &local_node_id, &dst_node, pkt).await {
        return;
    }

    let route = {
        let r = plane.router.read().await;
        r.select_domestic_path(&dst_node, false)
    };
    let Some(route) = route else {
        trace!(%dst_node, "No domestic route available for destination peer");
        return;
    };

    let (next_hop, frame_type, wire_payload) = if route.via_relay {
        let relay = RelayPacket::new(*dst_node.as_bytes(), DEFAULT_RELAY_TTL, pkt.to_vec());
        match relay.encode() {
            Ok(encoded) => (route.next_hop, FrameType::RelayForward, encoded),
            Err(e) => {
                trace!(error = %e, "Failed to encode RelayForward packet");
                return;
            }
        }
    } else {
        (route.next_hop, FrameType::IpPacket, pkt.to_vec())
    };

    let encrypted = {
        let mut table = plane.sessions.lock().await;
        let res = table.encrypt_for_peer(next_hop.as_bytes(), frame_type, &wire_payload);
        plane
            .metrics
            .active_sessions
            .store(table.active_session_count(), Ordering::Relaxed);
        res
    };

    match encrypted {
        Ok((peer_addr, frame)) => {
            let send_addr = resolve_peer_send_addr(plane, next_hop, peer_addr).await;
            if let Err(e) = udp_sock.send_to(&frame, send_addr).await {
                trace!(error = %e, peer_addr = %send_addr, "Failed to send ObfUDP frame");
                return;
            }
            plane.metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
            if route.via_relay {
                plane.metrics.relayed_packets.fetch_add(1, Ordering::Relaxed);
            }
            let mut r = plane.router.write().await;
            r.record_link_sent(local_node_id, next_hop, true);
        }
        Err(e) => {
            trace!(error = %e, %next_hop, "No active ObfUDP session for next hop");
        }
    }
}

async fn handle_udp_inbound<T: TunDevice>(
    raw: &[u8],
    src_addr: SocketAddr,
    local_node_id: NodeId,
    tun: &mut T,
    udp_sock: &UdpSocket,
    plane: &SharedDataPlane,
    mono_epoch: Instant,
) {
    let sessions = &plane.sessions;
    let router = &plane.router;
    let metrics = &plane.metrics;

    // 1. Demux STUN Binding Responses (0x0101 + magic cookie) to waiting probes.
    if raw.len() >= 20
        && raw[0..2] == [0x01, 0x01]
        && raw[4..8] == STUN_MAGIC_COOKIE.to_be_bytes()
    {
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&raw[8..20]);
        let waiter = {
            let mut waiters = plane.stun_waiters.lock().await;
            waiters.remove(&tx_id)
        };
        if let Some(tx) = waiter {
            let _ = tx.send(raw.to_vec());
        }
        return;
    }

    // 2. Demux obfuscated key-authenticated UDP hole-punch probes (zero plaintext VMP1 on wire).
    let probe_key = {
        let psk = *plane.network_psk.read().await;
        let nk = *plane.punch_network_key.read().await;
        derive_punch_probe_key(&psk, nk.as_ref())
    };
    if let Some((kind, token)) = decode_obf_punch_probe(&probe_key, raw) {
        if kind == PROBE_KIND_SYN {
            let ack = build_obf_punch_probe(&probe_key, PROBE_KIND_ACK, &token);
            if let Err(e) = udp_sock.send_to(&ack, src_addr).await {
                trace!(error = %e, %src_addr, "Failed to reply obfuscated punch ACK");
            }
        }
        let _ = plane.punch_events_tx.send((src_addr, token, kind));
        return;
    }

    // 3. Dispatch Noise_IK handshake frames (H1 init / H2 resp) using v3 header ranges.
    if raw.len() >= 4 {
        let (is_h1, is_h2) = {
            let table = sessions.lock().await;
            let cfg = table.config();
            (cfg.matches_h1(raw), cfg.matches_h2(raw))
        };
        if is_h1 {
            let psk = *plane.network_psk.read().await;
            let s_r_secret = *plane.local_x25519_secret.read().await;
            let (base_cfg, sender_idx) = {
                let mut table = sessions.lock().await;
                let idx = table.allocate_index();
                (table.config().clone(), idx)
            };
            let obf_cfg = plane.effective_obf_config(&base_cfg).await;
            match respond_handshake(obf_cfg, psk, s_r_secret, sender_idx, raw) {
                Ok((msg2, session, initiator_x25519_pub)) => {
                    let known_peer = {
                        let map = plane.known_peers.read().await;
                        map.get(&initiator_x25519_pub).cloned()
                    };
                    let peer = if let Some(p) = known_peer {
                        p
                    } else {
                        let disc = {
                            let map = plane.discovered_pubkeys.read().await;
                            map.get(&initiator_x25519_pub).cloned()
                        };
                        let Some(d) = disc else {
                            trace!(%src_addr, "Dropped H1 handshake from unknown peer pubkey");
                            return;
                        };
                        let revoked = plane.revoked_nodes.read().await;
                        if revoked.contains(&d.node_id.to_hex()) {
                            trace!(peer = %d.node_id, "Dropped H1 handshake from revoked discovered peer");
                            return;
                        }
                        drop(revoked);
                        let mut promoted = d;
                        promoted.addr = src_addr;
                        plane
                            .known_peers
                            .write()
                            .await
                            .insert(initiator_x25519_pub, promoted.clone());
                        promoted
                    };
                    if let Err(e) = udp_sock.send_to(&msg2, src_addr).await {
                        trace!(error = %e, %src_addr, "Failed to send ObfUDP H2 response");
                        return;
                    }
                    register_established_peer(plane, local_node_id, peer.node_id, src_addr, session)
                        .await;
                }
                Err(e) => {
                    trace!(error = %e, %src_addr, "Dropped invalid ObfUDP H1 handshake");
                }
            }
            return;
        } else if is_h2 {
            let candidates: Vec<PendingHandshake> = {
                let mut pending = plane.pending_handshakes.lock().await;
                std::mem::take(&mut *pending)
            };
            let mut matched = None;
            let mut remaining = Vec::with_capacity(candidates.len());
            // Prefer exact source address match first, then fallback to remaining entries.
            let mut ordered: Vec<PendingHandshake> = Vec::with_capacity(candidates.len());
            let mut others = Vec::new();
            for item in candidates {
                if item.peer_addr == src_addr {
                    ordered.push(item);
                } else {
                    others.push(item);
                }
            }
            ordered.extend(others);

            let mut iter = ordered.into_iter();
            while let Some(cand) = iter.next() {
                match cand.handshake.finish(raw) {
                    Ok(session) => {
                        matched = Some((cand.peer_node_id, session));
                        remaining.extend(iter);
                        break;
                    }
                    Err(_) => {
                        // Consume candidate only if we can't retry it; we need it back if another matches.
                        // `finish(self)` consumes `InitiatorHandshake`, so we only drop non-matching ones
                        // after checking exact addr first above.
                    }
                }
            }
            if !remaining.is_empty() {
                let mut pending = plane.pending_handshakes.lock().await;
                pending.extend(remaining);
            }
            if let Some((peer_node_id, session)) = matched {
                register_established_peer(plane, local_node_id, peer_node_id, src_addr, session)
                    .await;
            } else {
                trace!(%src_addr, "Dropped unmatched ObfUDP H2 response");
            }
            return;
        }
    }

    let decrypted = {
        let mut table = sessions.lock().await;
        let res = table.decrypt_from_addr(raw, src_addr);
        metrics
            .active_sessions
            .store(table.active_session_count(), Ordering::Relaxed);
        res
    };

    let pkt = match decrypted {
        Ok(p) => p,
        Err(e) => {
            // Spoofed, replayed, unknown-index, or corrupted packet: drop silently.
            trace!(error = %e, %src_addr, "Dropped invalid inbound ObfUDP frame");
            return;
        }
    };

    metrics.rx_packets.fetch_add(1, Ordering::Relaxed);
    let sender_node = NodeId::from_bytes(pkt.peer_id);
    {
        let mut seen = plane.peer_last_seen.write().await;
        seen.insert(sender_node, Instant::now());
    }
    if pkt.roamed {
        metrics.roamed_events.fetch_add(1, Ordering::Relaxed);
        debug!(peer = %sender_node, new_addr = %pkt.peer_addr, "Authenticated NAT roaming updated peer endpoint");
        let mut ep_map = plane.peer_endpoints.write().await;
        let rtt_ms = ep_map.get(&sender_node).map(|f| f.rtt_ms).unwrap_or(0);
        ep_map.insert(sender_node, PathFitness::evaluate(pkt.peer_addr, rtt_ms, 0));
    }
    {
        let mut r = router.write().await;
        r.record_link_received(sender_node, local_node_id, true, None);
        if let Some(stats) = r.link_stats(&sender_node, &local_node_id) {
            metrics
                .rtt_ewma_ms
                .store(stats.rtt_ewma_ms(), Ordering::Relaxed);
        }
    }

    match pkt.frame_type {
        FrameType::IpPacket => {
            if !check_group_acl_allowed(plane, &sender_node, &local_node_id, &pkt.payload).await {
                return;
            }
            if let Err(e) = tun.write_packet(&pkt.payload).await {
                debug!(error = %e, "TUN write_packet failed");
            }
        }
        FrameType::RelayForward => {
            let mut relay = match RelayPacket::decode(&pkt.payload) {
                Ok(r) => r,
                Err(e) => {
                    trace!(error = %e, "Dropped malformed RelayForward payload");
                    return;
                }
            };

            if relay.ttl > MAX_RELAY_TTL {
                metrics.relay_refused.fetch_add(1, Ordering::Relaxed);
                debug!(
                    ttl = relay.ttl,
                    max_ttl = MAX_RELAY_TTL,
                    from = %sender_node,
                    "Dropped RelayForward packet exceeding MAX_RELAY_TTL"
                );
                return;
            }

            let target_node = NodeId::from_bytes(relay.target_node_id);
            if target_node == local_node_id {
                let src_node = match extract_source_ip(&relay.payload) {
                    Some(ip) => {
                        let ip_map = plane.ip_to_node.read().await;
                        ip_map.get(&ip).copied().unwrap_or(sender_node)
                    }
                    None => sender_node,
                };
                if !check_group_acl_allowed(plane, &src_node, &local_node_id, &relay.payload).await
                {
                    return;
                }
                if let Err(e) = tun.write_packet(&relay.payload).await {
                    debug!(error = %e, "TUN write_packet failed for delivered relay payload");
                }
                return;
            }

            if !is_relay_forwarding_allowed(plane).await {
                metrics.relay_refused.fetch_add(1, Ordering::Relaxed);
                debug!(
                    target = %target_node,
                    from = %sender_node,
                    "Refused RelayForward transit due to node_class / disable_peer_relay guard"
                );
                return;
            }

            if let Err(e) = relay.decrement_ttl() {
                trace!(error = %e, %target_node, "Dropped RelayForward packet with exhausted TTL");
                return;
            }

            let next_hop = {
                let r = router.read().await;
                r.select_domestic_path(&target_node, false)
                    .map(|route| route.next_hop)
            };
            let Some(next_hop) = next_hop else {
                trace!(%target_node, "No domestic next hop to forward RelayForward packet");
                return;
            };
            if next_hop == local_node_id {
                return;
            }

            let encoded = match relay.encode() {
                Ok(b) => b,
                Err(e) => {
                    trace!(error = %e, "Failed to re-encode RelayForward packet");
                    return;
                }
            };

            let encrypted = {
                let mut table = sessions.lock().await;
                table.encrypt_for_peer(next_hop.as_bytes(), FrameType::RelayForward, &encoded)
            };

            match encrypted {
                Ok((dst_addr, frame)) => {
                    let send_addr = resolve_peer_send_addr(plane, next_hop, dst_addr).await;
                    if let Err(e) = udp_sock.send_to(&frame, send_addr).await {
                        trace!(error = %e, dst_addr = %send_addr, "Failed to forward RelayForward frame");
                        return;
                    }
                    metrics.relayed_packets.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    trace!(error = %e, %next_hop, "No active session for relay next hop");
                }
            }
        }
        FrameType::Control => {
            if let Some(signed) = decode_policy_gossip_frame(&pkt.payload) {
                debug!(
                    from = %sender_node,
                    epoch = signed.document.epoch,
                    "Received policy gossip Control frame"
                );
                let _ = plane
                    .inbound_policy_tx
                    .send((signed, "p2p_gossip".to_string()));
            } else if let Some(mut lsa) = decode_topology_lsa_frame(&pkt.payload) {
                if lsa.origin == local_node_id {
                    debug!(from = %sender_node, "Rejected spoofed VMTOP1 LSA claiming local_node_id origin");
                    return;
                }
                if lsa.origin != sender_node {
                    if lsa.ttl == DEFAULT_TOPOLOGY_LSA_HOP_TTL {
                        debug!(
                            from = %sender_node,
                            origin = %lsa.origin,
                            ttl = lsa.ttl,
                            "Rejected spoofed 1-hop VMTOP1 LSA with mismatched origin"
                        );
                        return;
                    }
                    let is_direct_neighbor = {
                        let seen = plane.peer_last_seen.read().await;
                        seen.contains_key(&lsa.origin)
                    };
                    if is_direct_neighbor {
                        debug!(
                            from = %sender_node,
                            origin = %lsa.origin,
                            "Rejected spoofed VMTOP1 LSA overriding direct neighbor"
                        );
                        return;
                    }
                }
                if lsa.neighbors.len() > MAX_TOPOLOGY_NEIGHBORS {
                    lsa.neighbors.truncate(MAX_TOPOLOGY_NEIGHBORS);
                }
                let origin_revoked = {
                    let r = plane.revoked_nodes.read().await;
                    r.contains(&lsa.origin.to_hex())
                };
                if origin_revoked {
                    return;
                }
                let is_fresh = {
                    let mut g = plane.topology_gossip.lock().await;
                    let prev_seq = g.last_seq.get(&lsa.origin).copied().unwrap_or(0);
                    if lsa.seq > prev_seq {
                        g.last_seq.insert(lsa.origin, lsa.seq);
                        g.last_seen.insert(lsa.origin, Instant::now());
                        g.last_lsa.insert(lsa.origin, lsa.clone());
                        true
                    } else {
                        false
                    }
                };
                if !is_fresh {
                    return;
                }
                register_discovered_node(plane, lsa.origin, lsa.origin_x25519_pub, None).await;
                {
                    let mut r = plane.router.write().await;
                    r.set_node_class(lsa.origin, lsa.node_class);
                    r.set_relay_opt_out(lsa.origin, !lsa.can_relay);
                }
                for n in &lsa.neighbors {
                    let n_revoked = {
                        let r = plane.revoked_nodes.read().await;
                        r.contains(&n.node_id.to_hex())
                    };
                    if n_revoked {
                        continue;
                    }
                    register_discovered_node(plane, n.node_id, n.x25519_pub, None).await;
                    let mut r = plane.router.write().await;
                    r.upsert_bidirectional_link(
                        lsa.origin,
                        n.node_id,
                        LinkMetrics {
                            rtt_ms: n.rtt_ms,
                            loss_bps: n.loss_bps,
                            direct: true,
                        },
                    );
                }
                flood_topology_lsa(&lsa, sender_node, udp_sock, plane).await;
            } else if let Some(mut coord) = decode_inband_punch_frame(&pkt.payload) {
                if coord.target != local_node_id {
                    if !is_relay_forwarding_allowed(plane).await {
                        metrics.relay_refused.fetch_add(1, Ordering::Relaxed);
                        debug!(
                            target = %coord.target,
                            from = %sender_node,
                            "Refused VMPCH1 transit forwarding due to node_class / disable_peer_relay guard"
                        );
                        return;
                    }
                    if coord.ttl == 0 {
                        return;
                    }
                    coord.ttl = coord.ttl.saturating_sub(1);
                    let next_hop = {
                        let r = plane.router.read().await;
                        r.select_domestic_path(&coord.target, false)
                            .map(|route| route.next_hop)
                    };
                    if let Some(nh) = next_hop {
                        if nh != local_node_id {
                            send_inband_punch_coord(nh, &coord, udp_sock, plane).await;
                        }
                    }
                } else {
                    let revoked = {
                        let r = plane.revoked_nodes.read().await;
                        r.contains(&coord.from.to_hex())
                    };
                    if revoked {
                        return;
                    }
                    let candidates: Vec<SocketAddr> = coord
                        .candidates
                        .iter()
                        .filter_map(|s| s.parse::<SocketAddr>().ok())
                        .collect();
                    let hint = candidates.first().copied();
                    register_discovered_node(plane, coord.from, coord.from_x25519_pub, hint).await;
                    let nat_type = parse_nat_type(&coord.nat_type);
                    let _ = plane.punch_cmd_tx.try_send(PunchCoordCmd::RegisterAndSpray {
                        peer_id: coord.from,
                        x25519_pub: coord.from_x25519_pub,
                        token: coord.token,
                        candidates,
                        nat_type,
                    });
                    if !coord.is_reply {
                        let reply = InbandPunchCoord {
                            from: local_node_id,
                            target: coord.from,
                            from_x25519_pub: *plane.local_x25519_pub.read().await,
                            token: coord.token,
                            candidates: build_local_candidates(udp_sock, plane).await,
                            nat_type: format_nat_type(*plane.local_nat_type.read().await),
                            is_reply: true,
                            ttl: DEFAULT_INBAND_PUNCH_TTL,
                        };
                        send_inband_punch_coord(sender_node, &reply, udp_sock, plane).await;
                    }
                }
            } else {
                trace!(from = %sender_node, len = pkt.payload.len(), "Ignored unrecognized Control frame");
            }
        }
        FrameType::Keepalive => {
            if let Some((tag, tx_mono_us)) = decode_keepalive_probe(&pkt.payload) {
                if tag == KEEPALIVE_PING_TAG {
                    let pong = encode_keepalive_probe(KEEPALIVE_PONG_TAG, tx_mono_us);
                    let frame_res = {
                        let mut table = sessions.lock().await;
                        table.encrypt_for_peer(sender_node.as_bytes(), FrameType::Keepalive, &pong)
                    };
                    if let Ok((dst_addr, frame)) = frame_res {
                        let send_addr = resolve_peer_send_addr(plane, sender_node, dst_addr).await;
                        let _ = udp_sock.send_to(&frame, send_addr).await;
                    }
                } else if tag == KEEPALIVE_PONG_TAG {
                    let now_us = mono_epoch.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    let rtt_ms = (now_us.saturating_sub(tx_mono_us) / 1000).min(u32::MAX as u64) as u32;
                    let mut r = router.write().await;
                    r.record_link_received(sender_node, local_node_id, true, Some(rtt_ms));
                    r.record_link_received(local_node_id, sender_node, true, Some(rtt_ms));
                    metrics.rtt_ewma_ms.store(
                        r.link_stats(&sender_node, &local_node_id)
                            .map(|s| s.rtt_ewma_ms())
                            .unwrap_or(rtt_ms),
                        Ordering::Relaxed,
                    );
                }
            }
        }
        FrameType::ReflectProbe => {}
    }
}
