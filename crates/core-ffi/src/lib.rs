//! Clean-room C-ABI facade for VeilMesh core engine.
//!
//! Designed for mobile (iOS `NEPacketTunnelProvider` 50 MiB Jetsam limit, target <20 MiB RSS)
//! and desktop embedding. Handles are stored in a synchronized registry keyed by opaque
//! non-null integer handles so double-free and invalid-handle calls are safe and never
//! dereference freed memory.

#[cfg(target_os = "android")]
pub mod jni;

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::{c_void, CStr, CString};
use std::net::SocketAddr;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use core_identity::invite::{network_bucket_id, InviteUri};
use core_identity::{
    IdentityError, NetworkId, NodeId, NodeKeyPair, RootKeyPair, SignedPolicyDocument, VirtualAddrs,
};
use core_mesh::{LinkMetrics, MeshRouter};
use core_nat::{
    classify_nat, decode_obf_punch_probe, decode_stun_message, encode_binding_request,
    encode_obf_punch_probe, NatProbeObservations, NatType, OBF_PUNCH_MAX_PAD, PROBE_KIND_ACK,
    PROBE_KIND_SYN,
};
use core_obfudp::{
    respond_handshake, FrameType, InitiatorHandshake, ObfConfig, SessionTable,
};
use core_stealthtls::{PaddingScheme, StealthClientConfig, StealthStream};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

/// Return codes for C-ABI functions.
pub const VM_OK: i32 = 0;
pub const VM_ERR_NULL: i32 = -1;
pub const VM_ERR_INVALID_HANDLE: i32 = -2;
pub const VM_ERR_INVALID_UTF8: i32 = -3;
pub const VM_ERR_INVALID_ARG: i32 = -4;
pub const VM_ERR_ALREADY_RUNNING: i32 = -5;
pub const VM_ERR_NOT_RUNNING: i32 = -6;
pub const VM_ERR_INTERNAL: i32 = -7;
pub const VM_ERR_POOL_FULL: i32 = -8;
pub const VM_ERR_OVERSIZED: i32 = -9;
pub const VM_ERR_POLICY_INVALID: i32 = -10;
pub const VM_ERR_STALE_EPOCH: i32 = -11;

/// Packet pool defaults tuned for iOS 50 MiB Jetsam ceiling (target <20 MiB RSS).
pub const DEFAULT_POOL_CAPACITY_SLOTS: usize = 256;
pub const MAX_POOL_CAPACITY_SLOTS: usize = 1024;
pub const POOL_SLOT_BYTES: usize = 2048;
pub const TARGET_RSS_LIMIT_BYTES: usize = 20 * 1024 * 1024;
pub const IOS_JETSAM_LIMIT_BYTES: usize = 50 * 1024 * 1024;

/// Android `VpnService.protect(fd)` callback signature.
/// Returns `0` (`VM_OK`) on success or non-zero on failure.
pub type VmProtectSocketFn = Option<unsafe extern "C" fn(fd: i32, user_data: *mut c_void) -> i32>;

/// iOS `NEPacketTunnelFlow.writePackets` / outbound packet delivery callback signature.
pub type VmPacketOutputFn =
    Option<unsafe extern "C" fn(data: *const u8, len: usize, user_data: *mut c_void)>;

/// Opaque engine handle exposed across the C ABI.
/// Never constructed or dereferenced directly; its pointer value is an opaque handle ID.
#[repr(C)]
pub struct VmEngine {
    _private: [u8; 0],
}

/// Bounded memory statistics snapshot returned to host platforms (iOS/Android/Desktop).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmMemoryStats {
    pub pool_capacity_slots: usize,
    pub pool_in_use_slots: usize,
    pub pool_slot_bytes: usize,
    pub pool_allocated_bytes: usize,
    pub pool_budget_bytes: usize,
    pub target_rss_limit_bytes: usize,
    pub ios_jetsam_limit_bytes: usize,
}

#[derive(Clone, Copy)]
struct ProtectCallback {
    func: unsafe extern "C" fn(fd: i32, user_data: *mut c_void) -> i32,
    user_data: usize,
}

#[derive(Clone, Copy)]
struct PacketFlowCallback {
    func: unsafe extern "C" fn(data: *const u8, len: usize, user_data: *mut c_void),
    user_data: usize,
}

#[cfg(unix)]
fn socket_raw_fd(sock: &std::net::UdpSocket) -> i32 {
    use std::os::unix::io::AsRawFd;
    sock.as_raw_fd()
}

#[cfg(windows)]
fn socket_raw_fd(sock: &std::net::UdpSocket) -> i32 {
    use std::os::windows::io::AsRawSocket;
    sock.as_raw_socket() as i32
}

#[cfg(not(any(unix, windows)))]
fn socket_raw_fd(_sock: &std::net::UdpSocket) -> i32 {
    -1
}

#[cfg(unix)]
fn tcp_raw_fd(sock: &tokio::net::TcpStream) -> i32 {
    use std::os::unix::io::AsRawFd;
    sock.as_raw_fd()
}

#[cfg(windows)]
fn tcp_raw_fd(sock: &tokio::net::TcpStream) -> i32 {
    use std::os::windows::io::AsRawSocket;
    sock.as_raw_socket() as i32
}

#[cfg(not(any(unix, windows)))]
fn tcp_raw_fd(_sock: &tokio::net::TcpStream) -> i32 {
    -1
}

fn derive_network_psk(network_id: &NetworkId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veilmesh-ffi-obfudp-psk-v2");
    hasher.update(network_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn derive_punch_probe_key(network_id_bytes: &[u8; 32], network_key: Option<&[u8; 32]>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veilmesh-obf-punch-v2");
    hasher.update(network_key.unwrap_or(network_id_bytes));
    *hasher.finalize().as_bytes()
}

fn derive_endpoint_key(network_id: &NetworkId, network_key: Option<[u8; 32]>) -> [u8; 32] {
    if let Some(nk) = network_key {
        return nk;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"veilmesh-ep-fallback-v1");
    hasher.update(network_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn build_obf_punch_probe(key: &[u8; 32], kind: u8, token: &[u8; 16]) -> Vec<u8> {
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut pad_byte = [0u8; 1];
    rand::rngs::OsRng.fill_bytes(&mut pad_byte);
    let pad_len = (pad_byte[0] as usize) % (OBF_PUNCH_MAX_PAD + 1);
    encode_obf_punch_probe(key, kind, token, &nonce, pad_len)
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

const RDV_REG_DOMAIN: &[u8] = b"veilmesh-rdv-reg-v1";
const RDV_MAX_ENVELOPE_BYTES: usize = 256 * 1024;
const DISCOVERY_IO_TIMEOUT: Duration = Duration::from_secs(2);
const DISCOVERY_REGISTRATION_TTL_SEC: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EndpointPayload {
    x25519_pub_hex: String,
    #[serde(default)]
    candidates: Vec<String>,
    #[serde(default)]
    nat_type: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RdvClientMsg {
    RegisterEndpoints {
        node_id: String,
        e2ee_endpoints_blob: String,
        ttl_sec: u64,
        timestamp_sec: u64,
        signature_hex: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        network_bucket: Option<String>,
    },
    ListNetworkPeers {
        network_bucket: String,
    },
}

#[derive(Debug, Deserialize)]
struct RdvPeerEntry {
    node_id: String,
    e2ee_endpoints_blob: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RdvServerMsg {
    Ack,
    NetworkPeers { peers: Vec<RdvPeerEntry> },
    #[serde(other)]
    Other,
}

#[derive(Default)]
struct RdvFrameBuffer {
    buf: Vec<u8>,
}

impl RdvFrameBuffer {
    fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    fn try_pop(&mut self) -> Result<Option<RdvServerMsg>, ()> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len > RDV_MAX_ENVELOPE_BYTES {
            self.buf.clear();
            return Err(());
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let msg = serde_json::from_slice(&self.buf[4..4 + len]).map_err(|_| ())?;
        self.buf.drain(..4 + len);
        Ok(Some(msg))
    }
}

fn encode_rdv_frame(msg: &RdvClientMsg) -> Result<Vec<u8>, ()> {
    let body = serde_json::to_vec(msg).map_err(|_| ())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn encrypt_endpoint_blob(key: &[u8; 32], payload: &EndpointPayload) -> Result<String, ()> {
    let pt = serde_json::to_vec(payload).map_err(|_| ())?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_slice())
        .map_err(|_| ())?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(hex::encode(out))
}

fn decrypt_endpoint_blob(key: &[u8; 32], blob_hex: &str) -> Result<EndpointPayload, ()> {
    let raw = hex::decode(blob_hex.trim()).map_err(|_| ())?;
    if raw.len() < 12 + 16 {
        return Err(());
    }
    let (nonce_bytes, ct) = raw.split_at(12);
    let cipher = ChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| ())?;
    serde_json::from_slice(&pt).map_err(|_| ())
}

fn registration_digest_with_bucket(
    node_id: &NodeId,
    timestamp_sec: u64,
    e2ee_endpoints_blob: &str,
    network_bucket: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RDV_REG_DOMAIN);
    hasher.update(node_id.as_bytes());
    hasher.update(&timestamp_sec.to_be_bytes());
    hasher.update(e2ee_endpoints_blob.as_bytes());
    hasher.update(network_bucket.as_bytes());
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Debug)]
struct DiscoveryConfig {
    rendezvous_addr: Option<String>,
    network_id: NetworkId,
    network_key: Option<[u8; 32]>,
    server_pubkey: Option<[u8; 32]>,
    short_id: Option<[u8; 8]>,
    sni: Option<String>,
    stun_server: Option<String>,
}

#[derive(Clone, Debug)]
struct DiscoveryState {
    rendezvous_connected: bool,
    discovered_peers: usize,
    auto_punch_active: bool,
    nat_type: String,
}

impl Default for DiscoveryState {
    fn default() -> Self {
        Self {
            rendezvous_connected: false,
            discovered_peers: 0,
            auto_punch_active: false,
            nat_type: "Unknown".to_string(),
        }
    }
}

async fn probe_stun_nat(
    stun_addr: &str,
    protect_cb: Option<ProtectCallback>,
) -> (NatType, Option<SocketAddr>) {
    let Ok(target_addr) = tokio::net::lookup_host(stun_addr)
        .await
        .ok()
        .and_then(|mut it| it.next())
        .ok_or(())
    else {
        return (NatType::Unknown, None);
    };

    let bind_addr = if target_addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let Ok(std_sock) = std::net::UdpSocket::bind(bind_addr) else {
        return (NatType::Unknown, None);
    };
    if std_sock.set_nonblocking(true).is_err() {
        return (NatType::Unknown, None);
    }
    if let Some(protect) = protect_cb {
        let fd = socket_raw_fd(&std_sock);
        let rc = unsafe { (protect.func)(fd, protect.user_data as *mut c_void) };
        if rc != VM_OK {
            return (NatType::Unknown, None);
        }
    }
    let Ok(sock) = tokio::net::UdpSocket::from_std(std_sock) else {
        return (NatType::Unknown, None);
    };

    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);
    let req = encode_binding_request(tx_id, false, false);
    if sock.send_to(&req, target_addr).await.is_err() {
        return (NatType::Unknown, None);
    }

    let mut buf = [0u8; 512];
    let recv = tokio::time::timeout(DISCOVERY_IO_TIMEOUT, sock.recv_from(&mut buf)).await;
    let Ok(Ok((n, _))) = recv else {
        return (NatType::Unknown, None);
    };
    let Ok(msg) = decode_stun_message(&buf[..n]) else {
        return (NatType::Unknown, None);
    };
    if msg.tx_id != tx_id {
        return (NatType::Unknown, None);
    }
    let Some(mapped) = msg.effective_mapped_addr() else {
        return (NatType::Unknown, None);
    };
    let Ok(local_addr) = sock.local_addr() else {
        return (NatType::Unknown, Some(mapped));
    };
    let obs = NatProbeObservations {
        local_addr,
        mapped_primary: mapped,
        mapped_alt_port: None,
        mapped_alt_ip: None,
        recv_from_alt_ip_alt_port: false,
        recv_from_same_ip_alt_port: false,
        mapped_samples: Vec::new(),
    };
    (classify_nat(&obs), Some(mapped))
}

#[allow(clippy::too_many_arguments)]
async fn run_auto_discovery_task(
    cfg: DiscoveryConfig,
    node_keys: NodeKeyPair,
    local_udp_addr: SocketAddr,
    protect_cb: Option<ProtectCallback>,
    discovery_state: Arc<Mutex<DiscoveryState>>,
    control_tx: mpsc::Sender<RuntimeControl>,
) {
    {
        if let Ok(mut ds) = discovery_state.lock() {
            ds.auto_punch_active = true;
            ds.rendezvous_connected = false;
        }
    }

    let mut candidates = vec![local_udp_addr.to_string()];
    let nat_label = if let Some(ref stun_addr) = cfg.stun_server {
        let (nat_type, mapped_opt) = probe_stun_nat(stun_addr, protect_cb).await;
        if let Some(mapped) = mapped_opt {
            let s = mapped.to_string();
            if !candidates.contains(&s) {
                candidates.push(s);
            }
        }
        let label = format_nat_type(nat_type);
        if let Ok(mut ds) = discovery_state.lock() {
            ds.nat_type = label.clone();
        }
        label
    } else {
        "Unknown".to_string()
    };

    let (Some(rdv_addr), Some(server_pk), Some(short_id)) = (
        cfg.rendezvous_addr.as_deref(),
        cfg.server_pubkey,
        cfg.short_id,
    ) else {
        return;
    };

    let Ok(Ok(tcp)) =
        tokio::time::timeout(DISCOVERY_IO_TIMEOUT, tokio::net::TcpStream::connect(rdv_addr)).await
    else {
        return;
    };
    if let Some(protect) = protect_cb {
        let fd = tcp_raw_fd(&tcp);
        let rc = unsafe { (protect.func)(fd, protect.user_data as *mut c_void) };
        if rc != VM_OK {
            return;
        }
    }

    let cli_cfg = StealthClientConfig {
        server_name: cfg
            .sni
            .clone()
            .unwrap_or_else(|| "www.cloudflare.com".to_string()),
        server_public_key: server_pk,
        short_id,
        padding: PaddingScheme::default(),
    };
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(DISCOVERY_IO_TIMEOUT, StealthStream::connect(tcp, &cli_cfg)).await
    else {
        return;
    };

    let ep_key = derive_endpoint_key(&cfg.network_id, cfg.network_key);
    let bucket_hex = hex::encode(network_bucket_id(&cfg.network_id));
    let payload = EndpointPayload {
        x25519_pub_hex: hex::encode(node_keys.x25519_public()),
        candidates,
        nat_type: nat_label,
    };
    let Ok(blob) = encrypt_endpoint_blob(&ep_key, &payload) else {
        return;
    };
    let node_id = node_keys.node_id();
    let ts = unix_now_sec();
    let digest = registration_digest_with_bucket(&node_id, ts, &blob, &bucket_hex);
    let sig_hex = hex::encode(node_keys.sign(&digest));

    let reg_msg = RdvClientMsg::RegisterEndpoints {
        node_id: node_id.to_hex(),
        e2ee_endpoints_blob: blob,
        ttl_sec: DISCOVERY_REGISTRATION_TTL_SEC,
        timestamp_sec: ts,
        signature_hex: sig_hex,
        network_bucket: Some(bucket_hex.clone()),
    };
    let list_msg = RdvClientMsg::ListNetworkPeers {
        network_bucket: bucket_hex,
    };
    let (Ok(reg_frame), Ok(list_frame)) = (encode_rdv_frame(&reg_msg), encode_rdv_frame(&list_msg))
    else {
        return;
    };
    if stream.send_data(&reg_frame).await.is_err() {
        return;
    }
    if stream.send_data(&list_frame).await.is_err() {
        return;
    }

    if let Ok(mut ds) = discovery_state.lock() {
        ds.rendezvous_connected = true;
    }

    let mut frame_buf = RdvFrameBuffer::default();
    let mut got_peers = false;
    while !got_peers {
        let Ok(Ok(Some(chunk))) =
            tokio::time::timeout(DISCOVERY_IO_TIMEOUT, stream.recv_data()).await
        else {
            break;
        };
        frame_buf.push(&chunk);
        loop {
            match frame_buf.try_pop() {
                Ok(Some(RdvServerMsg::Ack)) => {}
                Ok(Some(RdvServerMsg::NetworkPeers { peers })) => {
                    let mut count = 0usize;
                    let self_hex = node_id.to_hex();
                    for entry in peers {
                        if entry.node_id == self_hex {
                            continue;
                        }
                        let Ok(peer_id) = NodeId::from_hex(&entry.node_id) else {
                            continue;
                        };
                        let Ok(ep) = decrypt_endpoint_blob(&ep_key, &entry.e2ee_endpoints_blob)
                        else {
                            continue;
                        };
                        let Ok(x_bytes) = hex::decode(ep.x25519_pub_hex.trim()) else {
                            continue;
                        };
                        let Ok(x25519_pub) = <[u8; 32]>::try_from(x_bytes) else {
                            continue;
                        };
                        let mut sent_any = false;
                        for cand in ep.candidates {
                            if let Ok(addr) = cand.parse::<SocketAddr>() {
                                sent_any = true;
                                let _ = control_tx
                                    .send(RuntimeControl::SendObfPunch {
                                        node_id: peer_id,
                                        x25519_pub,
                                        addr,
                                    })
                                    .await;
                            }
                        }
                        if sent_any {
                            count += 1;
                        }
                    }
                    if let Ok(mut ds) = discovery_state.lock() {
                        ds.discovered_peers = count;
                    }
                    got_peers = true;
                    break;
                }
                Ok(Some(RdvServerMsg::Other)) => {}
                Ok(None) => break,
                Err(()) => {
                    got_peers = true;
                    break;
                }
            }
        }
    }
}

enum RuntimeControl {
    UpdatePacketFlowCb(Option<PacketFlowCallback>),
    UpdateExitNode(Option<NodeId>),
    UpdateRevoked(BTreeSet<NodeId>),
    UpdateJoinUri(DiscoveryConfig),
    SendObfPunch {
        node_id: NodeId,
        x25519_pub: [u8; 32],
        addr: SocketAddr,
    },
    #[cfg_attr(not(test), allow(dead_code))]
    RegisterPeer {
        node_id: NodeId,
        x25519_pub: [u8; 32],
        addr: SocketAddr,
        initiate_handshake: bool,
    },
}

struct RuntimeStartParams {
    node_id: NodeId,
    ed25519_secret: [u8; 32],
    x25519_secret: [u8; 32],
    psk: [u8; 32],
    listen_addr: String,
    pool_capacity: usize,
    protect_cb: Option<ProtectCallback>,
    packet_flow_cb: Option<PacketFlowCallback>,
    exit_node: Option<NodeId>,
    discovery_cfg: Option<DiscoveryConfig>,
    discovery_state: Arc<Mutex<DiscoveryState>>,
    has_active_peer: Arc<AtomicBool>,
    in_flight_outbound: Arc<AtomicUsize>,
}

/// Lightweight dedicated Tokio `current_thread` runtime tuned for mobile (<20 MiB RSS).
/// Hosts a real `core-obfudp::SessionTable`, `core-mesh::MeshRouter`, and bound UDP socket.
struct EngineRuntime {
    shutdown_tx: Option<oneshot::Sender<()>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    control_tx: mpsc::Sender<RuntimeControl>,
    listen_addr: SocketAddr,
    join_handle: Option<JoinHandle<()>>,
    alive: Arc<AtomicBool>,
}

impl EngineRuntime {
    fn start(params: RuntimeStartParams) -> Result<Self, i32> {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let (outbound_tx, mut outbound_rx) =
            mpsc::channel::<Vec<u8>>(params.pool_capacity.clamp(1, MAX_POOL_CAPACITY_SLOTS));
        let (control_tx, mut control_rx) = mpsc::channel::<RuntimeControl>(32);
        let control_tx_worker = control_tx.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<SocketAddr, i32>>();
        let alive = Arc::new(AtomicBool::new(false));
        let alive_worker = Arc::clone(&alive);

        let join_handle = std::thread::Builder::new()
            .name("vm-rt".to_string())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => {
                        let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                        return;
                    }
                };

                let std_sock = match std::net::UdpSocket::bind(&params.listen_addr) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                        return;
                    }
                };
                if std_sock.set_nonblocking(true).is_err() {
                    let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                    return;
                }
                if let Some(protect) = params.protect_cb {
                    let fd = socket_raw_fd(&std_sock);
                    let rc = unsafe { (protect.func)(fd, protect.user_data as *mut c_void) };
                    if rc != VM_OK {
                        let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                        return;
                    }
                }
                let local_addr = match std_sock.local_addr() {
                    Ok(a) => a,
                    Err(_) => {
                        let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                        return;
                    }
                };

                rt.block_on(async move {
                    let socket = match tokio::net::UdpSocket::from_std(std_sock) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = ready_tx.send(Err(VM_ERR_INTERNAL));
                            return;
                        }
                    };

                    let obf_cfg = ObfConfig::derive_from_psk(&params.psk);
                    let mut session_table = SessionTable::new(obf_cfg.clone());
                    let mut router = MeshRouter::new(params.node_id);
                    let mut peer_x25519_by_node: HashMap<NodeId, [u8; 32]> = HashMap::new();
                    let mut node_by_x25519: HashMap<[u8; 32], NodeId> = HashMap::new();
                    let mut pending_handshakes: HashMap<
                        SocketAddr,
                        (NodeId, [u8; 32], InitiatorHandshake),
                    > = HashMap::new();
                    let mut pending_punches: HashMap<[u8; 16], (NodeId, [u8; 32], SocketAddr)> =
                        HashMap::new();
                    let mut punch_key: [u8; 32] = params
                        .discovery_cfg
                        .as_ref()
                        .map(|dc| {
                            derive_punch_probe_key(
                                dc.network_id.as_bytes(),
                                dc.network_key.as_ref(),
                            )
                        })
                        .unwrap_or_else(|| derive_punch_probe_key(&[0u8; 32], Some(&params.psk)));
                    let mut packet_flow_cb = params.packet_flow_cb;
                    let mut exit_node = params.exit_node;
                    let mut recv_buf = vec![0u8; POOL_SLOT_BYTES];
                    let mut discovery_handle: Option<tokio::task::JoinHandle<()>> = None;

                    if let Some(dcfg) = params.discovery_cfg.clone() {
                        punch_key = derive_punch_probe_key(
                            dcfg.network_id.as_bytes(),
                            dcfg.network_key.as_ref(),
                        );
                        let node_keys =
                            NodeKeyPair::from_secrets(params.ed25519_secret, params.x25519_secret);
                        let ds = Arc::clone(&params.discovery_state);
                        let ctrl_tx_bg = control_tx_worker.clone();
                        discovery_handle = Some(tokio::spawn(run_auto_discovery_task(
                            dcfg,
                            node_keys,
                            local_addr,
                            params.protect_cb,
                            ds,
                            ctrl_tx_bg,
                        )));
                    }

                    alive_worker.store(true, Ordering::Release);
                    let _ = ready_tx.send(Ok(local_addr));

                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => {
                                break;
                            }
                            ctrl = control_rx.recv() => {
                                let Some(ctrl) = ctrl else { break; };
                                match ctrl {
                                    RuntimeControl::UpdatePacketFlowCb(cb) => {
                                        packet_flow_cb = cb;
                                    }
                                    RuntimeControl::UpdateExitNode(exit) => {
                                        exit_node = exit;
                                    }
                                    RuntimeControl::UpdateRevoked(revoked) => {
                                        router.set_revoked_nodes(revoked);
                                    }
                                    RuntimeControl::UpdateJoinUri(dcfg) => {
                                        if let Some(h) = discovery_handle.take() {
                                            h.abort();
                                        }
                                        punch_key = derive_punch_probe_key(
                                            dcfg.network_id.as_bytes(),
                                            dcfg.network_key.as_ref(),
                                        );
                                        let node_keys = NodeKeyPair::from_secrets(
                                            params.ed25519_secret,
                                            params.x25519_secret,
                                        );
                                        let ds = Arc::clone(&params.discovery_state);
                                        let ctrl_tx_bg = control_tx_worker.clone();
                                        discovery_handle = Some(tokio::spawn(run_auto_discovery_task(
                                            dcfg,
                                            node_keys,
                                            local_addr,
                                            params.protect_cb,
                                            ds,
                                            ctrl_tx_bg,
                                        )));
                                    }
                                    RuntimeControl::SendObfPunch {
                                        node_id,
                                        x25519_pub,
                                        addr,
                                    } => {
                                        peer_x25519_by_node.insert(node_id, x25519_pub);
                                        node_by_x25519.insert(x25519_pub, node_id);
                                        let mut token = [0u8; 16];
                                        rand::rngs::OsRng.fill_bytes(&mut token);
                                        pending_punches.insert(token, (node_id, x25519_pub, addr));
                                        let probe =
                                            build_obf_punch_probe(&punch_key, PROBE_KIND_SYN, &token);
                                        let _ = socket.send_to(&probe, addr).await;
                                    }
                                    RuntimeControl::RegisterPeer {
                                        node_id,
                                        x25519_pub,
                                        addr,
                                        initiate_handshake,
                                    } => {
                                        peer_x25519_by_node.insert(node_id, x25519_pub);
                                        node_by_x25519.insert(x25519_pub, node_id);
                                        params.has_active_peer.store(true, Ordering::Release);
                                        router.upsert_bidirectional_link(
                                            params.node_id,
                                            node_id,
                                            LinkMetrics::direct(1),
                                        );
                                        if initiate_handshake {
                                            let local_idx = session_table.allocate_index();
                                            if let Ok((init, msg1)) = InitiatorHandshake::initiate(
                                                obf_cfg.clone(),
                                                params.psk,
                                                params.x25519_secret,
                                                x25519_pub,
                                                local_idx,
                                            ) {
                                                pending_handshakes
                                                    .insert(addr, (node_id, x25519_pub, init));
                                                let _ = socket.send_to(&msg1, addr).await;
                                            }
                                        }
                                    }
                                }
                            }
                            pkt_opt = outbound_rx.recv() => {
                                let Some(pkt) = pkt_opt else { break; };
                                let target_opt = exit_node
                                    .filter(|id| peer_x25519_by_node.contains_key(id))
                                    .or_else(|| peer_x25519_by_node.keys().copied().next());
                                if let Some(target) = target_opt {
                                    let next_hop = router
                                        .next_hop_for(&target)
                                        .map(|r| r.next_hop)
                                        .unwrap_or(target);
                                    if let Some(peer_x25519) = peer_x25519_by_node.get(&next_hop) {
                                        if let Ok((peer_addr, wire_frame)) =
                                            session_table.encrypt_for_peer(
                                                peer_x25519,
                                                FrameType::IpPacket,
                                                &pkt,
                                            )
                                        {
                                            let _ = socket.send_to(&wire_frame, peer_addr).await;
                                        }
                                    }
                                }
                                params.in_flight_outbound.fetch_sub(1, Ordering::Release);
                            }
                            recv_res = socket.recv_from(&mut recv_buf) => {
                                let Ok((n, src_addr)) = recv_res else {
                                    continue;
                                };
                                let wire = &recv_buf[..n];
                                if n < 4 {
                                    continue;
                                }
                                if obf_cfg.matches_h1(wire) {
                                    let local_idx = session_table.allocate_index();
                                    if let Ok((msg2, resp_sess, peer_x25519)) = respond_handshake(
                                        obf_cfg.clone(),
                                        params.psk,
                                        params.x25519_secret,
                                        local_idx,
                                        wire,
                                    ) {
                                        session_table.insert_session(
                                            peer_x25519,
                                            src_addr,
                                            resp_sess,
                                        );
                                        params.has_active_peer.store(true, Ordering::Release);
                                        if let Some(&peer_node) = node_by_x25519.get(&peer_x25519) {
                                            router.upsert_bidirectional_link(
                                                params.node_id,
                                                peer_node,
                                                LinkMetrics::direct(1),
                                            );
                                        }
                                        let _ = socket.send_to(&msg2, src_addr).await;
                                    }
                                } else if obf_cfg.matches_h2(wire) {
                                    if let Some((peer_node, peer_x25519, init)) =
                                        pending_handshakes.remove(&src_addr)
                                    {
                                        if let Ok(init_sess) = init.finish(wire) {
                                            session_table.insert_session(
                                                peer_x25519,
                                                src_addr,
                                                init_sess,
                                            );
                                            params.has_active_peer.store(true, Ordering::Release);
                                            router.upsert_bidirectional_link(
                                                params.node_id,
                                                peer_node,
                                                LinkMetrics::direct(1),
                                            );
                                        }
                                    }
                                } else if let Some((kind, token)) =
                                    decode_obf_punch_probe(&punch_key, wire)
                                {
                                    if kind == PROBE_KIND_SYN {
                                        let ack =
                                            build_obf_punch_probe(&punch_key, PROBE_KIND_ACK, &token);
                                        let _ = socket.send_to(&ack, src_addr).await;
                                    } else if kind == PROBE_KIND_ACK {
                                        if let Some((peer_node, peer_x25519, _)) =
                                            pending_punches.remove(&token)
                                        {
                                            peer_x25519_by_node.insert(peer_node, peer_x25519);
                                            node_by_x25519.insert(peer_x25519, peer_node);
                                            params.has_active_peer.store(true, Ordering::Release);
                                            router.upsert_bidirectional_link(
                                                params.node_id,
                                                peer_node,
                                                LinkMetrics::direct(1),
                                            );
                                            if let Ok(mut ds) = params.discovery_state.lock() {
                                                ds.discovered_peers = peer_x25519_by_node.len();
                                            }
                                            let local_idx = session_table.allocate_index();
                                            if let Ok((init, msg1)) = InitiatorHandshake::initiate(
                                                obf_cfg.clone(),
                                                params.psk,
                                                params.x25519_secret,
                                                peer_x25519,
                                                local_idx,
                                            ) {
                                                pending_handshakes.insert(
                                                    src_addr,
                                                    (peer_node, peer_x25519, init),
                                                );
                                                let _ = socket.send_to(&msg1, src_addr).await;
                                            }
                                        }
                                    }
                                } else {
                                    if let Ok(dec) = session_table.decrypt_from_addr(wire, src_addr) {
                                        if dec.frame_type == FrameType::IpPacket {
                                            if let Some(cb) = packet_flow_cb {
                                                unsafe {
                                                    (cb.func)(
                                                        dec.payload.as_ptr(),
                                                        dec.payload.len(),
                                                        cb.user_data as *mut c_void,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(h) = discovery_handle.take() {
                        h.abort();
                    }
                    if let Ok(mut ds) = params.discovery_state.lock() {
                        ds.auto_punch_active = false;
                        ds.rendezvous_connected = false;
                    }
                    // Drain any remaining outbound counters on shutdown.
                    while outbound_rx.try_recv().is_ok() {
                        params.in_flight_outbound.fetch_sub(1, Ordering::Release);
                    }
                    alive_worker.store(false, Ordering::Release);
                });
            })
            .map_err(|_| VM_ERR_INTERNAL)?;

        match ready_rx.recv() {
            Ok(Ok(listen_addr)) => Ok(Self {
                shutdown_tx: Some(shutdown_tx),
                outbound_tx,
                control_tx,
                listen_addr,
                join_handle: Some(join_handle),
                alive,
            }),
            Ok(Err(code)) => {
                let _ = join_handle.join();
                Err(code)
            }
            Err(_) => {
                let _ = join_handle.join();
                Err(VM_ERR_INTERNAL)
            }
        }
    }

    fn stop_and_join(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn try_send_control(&self, ctrl: RuntimeControl) -> bool {
        self.control_tx.try_send(ctrl).is_ok()
    }

    fn try_send_outbound(&self, pkt: Vec<u8>) -> Result<(), i32> {
        self.outbound_tx.try_send(pkt).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => VM_ERR_POOL_FULL,
            mpsc::error::TrySendError::Closed(_) => VM_ERR_NOT_RUNNING,
        })
    }
}

#[derive(Debug, Default, Deserialize)]
struct EngineConfig {
    #[serde(default)]
    network_id_hex: Option<String>,
    #[serde(default)]
    node_name: Option<String>,
    #[serde(default)]
    rendezvous_addr: Option<String>,
    #[serde(default)]
    listen_addr: Option<String>,
    #[serde(default)]
    join_uri: Option<String>,
    #[serde(default)]
    stun_server: Option<String>,
    #[serde(default)]
    packet_pool_capacity: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct EngineStatus {
    state: &'static str,
    runtime_active: bool,
    udp_listen_addr: Option<String>,
    node_id: String,
    network_id: String,
    virtual_ipv4: String,
    virtual_ipv6: String,
    exit_node: Option<String>,
    node_name: String,
    rendezvous_addr: Option<String>,
    rendezvous_connected: bool,
    discovered_peers: usize,
    auto_punch_active: bool,
    nat_type: String,
    join_uri: Option<String>,
    tun_fd: Option<i32>,
    policy_epoch: u64,
    started_at_sec: Option<u64>,
    pool_capacity_slots: usize,
    pool_in_use_slots: usize,
    pool_slot_bytes: usize,
    pool_budget_bytes: usize,
    target_rss_limit_bytes: usize,
    ios_jetsam_limit_bytes: usize,
}

struct BoundedPacketPool {
    capacity_slots: usize,
    slot_bytes: usize,
    free_slots: Vec<Vec<u8>>,
    queued: VecDeque<Vec<u8>>,
    in_use: usize,
}

impl BoundedPacketPool {
    fn new(capacity_slots: usize) -> Self {
        let clamped = capacity_slots.clamp(1, MAX_POOL_CAPACITY_SLOTS);
        Self {
            capacity_slots: clamped,
            slot_bytes: POOL_SLOT_BYTES,
            free_slots: Vec::new(),
            queued: VecDeque::new(),
            in_use: 0,
        }
    }

    fn alloc_slot(&mut self, data: &[u8]) -> Result<Vec<u8>, i32> {
        if data.len() > self.slot_bytes {
            return Err(VM_ERR_OVERSIZED);
        }
        if self.in_use >= self.capacity_slots {
            return Err(VM_ERR_POOL_FULL);
        }
        let mut buf = self
            .free_slots
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.slot_bytes));
        buf.clear();
        buf.extend_from_slice(data);
        self.in_use += 1;
        Ok(buf)
    }

    fn reclaim_slot(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if self.in_use > 0 {
            self.in_use -= 1;
        }
        if self.free_slots.len() + self.queued.len() < self.capacity_slots {
            self.free_slots.push(buf);
        }
    }

    fn enqueue(&mut self, data: &[u8]) -> Result<(), i32> {
        let slot = self.alloc_slot(data)?;
        self.queued.push_back(slot);
        Ok(())
    }

    fn stats(&self) -> VmMemoryStats {
        let budget = self.capacity_slots * self.slot_bytes;
        let allocated_slots = self.free_slots.len() + self.queued.len();
        let allocated = allocated_slots * self.slot_bytes;
        VmMemoryStats {
            pool_capacity_slots: self.capacity_slots,
            pool_in_use_slots: self.in_use,
            pool_slot_bytes: self.slot_bytes,
            pool_allocated_bytes: allocated,
            pool_budget_bytes: budget,
            target_rss_limit_bytes: TARGET_RSS_LIMIT_BYTES,
            ios_jetsam_limit_bytes: IOS_JETSAM_LIMIT_BYTES,
        }
    }

    fn release_all(&mut self) {
        self.queued.clear();
        self.queued.shrink_to_fit();
        self.free_slots.clear();
        self.free_slots.shrink_to_fit();
        self.in_use = 0;
    }
}

struct ParsedJoinUri {
    rendezvous_addr: Option<String>,
    network_id: Option<NetworkId>,
    network_key: Option<[u8; 32]>,
    server_pubkey: Option<[u8; 32]>,
    short_id: Option<[u8; 8]>,
    sni: Option<String>,
    stun_server: Option<String>,
}

/// Validates and parses `veilmesh://join?<k>=<v>&...` supporting both full signed
/// `InviteUri` format (`net=`, `rk=`, `rdv=`, `sid=`, `spk=`, `sni=`, `nk=`, `sig=`)
/// and legacy lightweight key=value format (`rendezvous=`, `network=`, `root=`, `token=`).
fn parse_join_uri(raw: &str) -> Result<ParsedJoinUri, i32> {
    let trimmed = raw.trim();
    if let Ok(invite) = InviteUri::from_uri(trimmed) {
        return Ok(ParsedJoinUri {
            rendezvous_addr: if invite.rendezvous_addr.is_empty() {
                None
            } else {
                Some(invite.rendezvous_addr)
            },
            network_id: Some(invite.network_id),
            network_key: invite.network_key,
            server_pubkey: invite.server_pubkey,
            short_id: Some(invite.short_id),
            sni: invite.sni,
            stun_server: None,
        });
    }

    let Some(query) = trimmed.strip_prefix("veilmesh://join?") else {
        return Err(VM_ERR_INVALID_ARG);
    };
    if query.is_empty() {
        return Err(VM_ERR_INVALID_ARG);
    }

    let mut rendezvous_addr = None;
    let mut network_id = None;
    let mut network_key = None;
    let mut server_pubkey = None;
    let mut short_id = None;
    let mut sni = None;
    let mut stun_server = None;
    let mut has_known_param = false;

    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(VM_ERR_INVALID_ARG);
        };
        if key.is_empty() || value.is_empty() {
            return Err(VM_ERR_INVALID_ARG);
        }
        match key {
            "rendezvous" | "relay" | "server" | "rdv" => {
                rendezvous_addr = Some(value.to_string());
                has_known_param = true;
            }
            "network" | "network_id" | "net" => {
                network_id = Some(NetworkId::from_hex(value).map_err(|_| VM_ERR_INVALID_ARG)?);
                has_known_param = true;
            }
            "root" | "rk" => {
                let bytes = hex::decode(value).map_err(|_| VM_ERR_INVALID_ARG)?;
                let root_pub: [u8; 32] = bytes.try_into().map_err(|_| VM_ERR_INVALID_ARG)?;
                if network_id.is_none() {
                    network_id = Some(NetworkId::from_root_public_key(&root_pub));
                }
                has_known_param = true;
            }
            "nk" => {
                let bytes = hex::decode(value).map_err(|_| VM_ERR_INVALID_ARG)?;
                let nk: [u8; 32] = bytes.try_into().map_err(|_| VM_ERR_INVALID_ARG)?;
                network_key = Some(nk);
                has_known_param = true;
            }
            "spk" => {
                let bytes = hex::decode(value).map_err(|_| VM_ERR_INVALID_ARG)?;
                let spk: [u8; 32] = bytes.try_into().map_err(|_| VM_ERR_INVALID_ARG)?;
                server_pubkey = Some(spk);
                has_known_param = true;
            }
            "sid" => {
                let bytes = hex::decode(value).map_err(|_| VM_ERR_INVALID_ARG)?;
                let sid: [u8; 8] = bytes.try_into().map_err(|_| VM_ERR_INVALID_ARG)?;
                short_id = Some(sid);
                has_known_param = true;
            }
            "sni" => {
                sni = Some(value.to_string());
                has_known_param = true;
            }
            "stun" => {
                stun_server = Some(value.to_string());
                has_known_param = true;
            }
            "token" => {
                has_known_param = true;
            }
            _ => {}
        }
    }

    if !has_known_param {
        return Err(VM_ERR_INVALID_ARG);
    }

    Ok(ParsedJoinUri {
        rendezvous_addr,
        network_id,
        network_key,
        server_pubkey,
        short_id,
        sni,
        stun_server,
    })
}

struct EngineState {
    network_id: NetworkId,
    network_key: Option<[u8; 32]>,
    server_pubkey: Option<[u8; 32]>,
    short_id: Option<[u8; 8]>,
    sni: Option<String>,
    stun_server: Option<String>,
    node_keys: NodeKeyPair,
    virtual_addrs: VirtualAddrs,
    node_name: String,
    rendezvous_addr: Option<String>,
    listen_addr: String,
    join_uri: Option<String>,
    exit_node: Option<NodeId>,
    tun_fd: Option<i32>,
    protect_cb: Option<ProtectCallback>,
    packet_flow_cb: Option<PacketFlowCallback>,
    has_active_peer: bool,
    has_active_peer_flag: Arc<AtomicBool>,
    discovery_state: Arc<Mutex<DiscoveryState>>,
    policy_epoch: u64,
    running: bool,
    started_at_sec: Option<u64>,
    runtime: Option<EngineRuntime>,
    in_flight_outbound: Arc<AtomicUsize>,
    packet_pool: BoundedPacketPool,
}

impl EngineState {
    fn new(cfg: EngineConfig) -> Result<Self, i32> {
        let mut network_id = match cfg.network_id_hex.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                NetworkId::from_hex(s.trim()).map_err(|_| VM_ERR_INVALID_ARG)?
            }
            _ => RootKeyPair::generate().network_id(),
        };
        let mut network_key = None;
        let mut server_pubkey = None;
        let mut short_id = None;
        let mut sni = None;
        let mut stun_server = cfg.stun_server.filter(|s| !s.trim().is_empty());
        let mut rendezvous_addr = cfg.rendezvous_addr.filter(|s| !s.trim().is_empty());
        let mut join_uri = None;

        if let Some(raw_uri) = cfg.join_uri.filter(|s| !s.trim().is_empty()) {
            let trimmed = raw_uri.trim();
            let parsed = parse_join_uri(trimmed)?;
            if let Some(addr) = parsed.rendezvous_addr {
                rendezvous_addr = Some(addr);
            }
            if let Some(net_id) = parsed.network_id {
                network_id = net_id;
            }
            network_key = parsed.network_key;
            server_pubkey = parsed.server_pubkey;
            short_id = parsed.short_id;
            sni = parsed.sni;
            if parsed.stun_server.is_some() {
                stun_server = parsed.stun_server;
            }
            join_uri = Some(trimmed.to_string());
        }

        let node_keys = NodeKeyPair::generate();
        let virtual_addrs = VirtualAddrs::derive(&network_id, &node_keys.node_id());
        let capacity = cfg
            .packet_pool_capacity
            .unwrap_or(DEFAULT_POOL_CAPACITY_SLOTS);
        let node_name = cfg
            .node_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "veilmesh-client".to_string());
        let listen_addr = cfg
            .listen_addr
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "127.0.0.1:0".to_string());

        Ok(Self {
            network_id,
            network_key,
            server_pubkey,
            short_id,
            sni,
            stun_server,
            node_keys,
            virtual_addrs,
            node_name,
            rendezvous_addr,
            listen_addr,
            join_uri,
            exit_node: None,
            tun_fd: None,
            protect_cb: None,
            packet_flow_cb: None,
            has_active_peer: false,
            has_active_peer_flag: Arc::new(AtomicBool::new(false)),
            discovery_state: Arc::new(Mutex::new(DiscoveryState::default())),
            policy_epoch: 0,
            running: false,
            started_at_sec: None,
            runtime: None,
            in_flight_outbound: Arc::new(AtomicUsize::new(0)),
            packet_pool: BoundedPacketPool::new(capacity),
        })
    }

    fn build_discovery_config(&self) -> Option<DiscoveryConfig> {
        if self.join_uri.is_none() {
            return None;
        }
        Some(DiscoveryConfig {
            rendezvous_addr: self.rendezvous_addr.clone(),
            network_id: self.network_id,
            network_key: self.network_key,
            server_pubkey: self.server_pubkey,
            short_id: self.short_id,
            sni: self.sni.clone(),
            stun_server: self.stun_server.clone(),
        })
    }

    fn memory_stats(&self) -> VmMemoryStats {
        let mut stats = self.packet_pool.stats();
        stats.pool_in_use_slots = stats
            .pool_in_use_slots
            .saturating_add(self.in_flight_outbound.load(Ordering::Acquire));
        stats
    }

    fn status(&self) -> EngineStatus {
        let stats = self.memory_stats();
        let runtime_active = self.runtime.as_ref().is_some_and(EngineRuntime::is_alive);
        let udp_listen_addr = self.runtime.as_ref().map(|rt| rt.listen_addr.to_string());
        let ds = self
            .discovery_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        EngineStatus {
            state: if self.running { "running" } else { "stopped" },
            runtime_active,
            udp_listen_addr,
            node_id: self.node_keys.node_id().to_hex(),
            network_id: self.network_id.to_hex(),
            virtual_ipv4: self.virtual_addrs.ipv4.to_string(),
            virtual_ipv6: self.virtual_addrs.ipv6.to_string(),
            exit_node: self.exit_node.map(|id| id.to_hex()),
            node_name: self.node_name.clone(),
            rendezvous_addr: self.rendezvous_addr.clone(),
            rendezvous_connected: ds.rendezvous_connected,
            discovered_peers: ds.discovered_peers,
            auto_punch_active: ds.auto_punch_active,
            nat_type: ds.nat_type,
            join_uri: self.join_uri.clone(),
            tun_fd: self.tun_fd,
            policy_epoch: self.policy_epoch,
            started_at_sec: self.started_at_sec,
            pool_capacity_slots: stats.pool_capacity_slots,
            pool_in_use_slots: stats.pool_in_use_slots,
            pool_slot_bytes: stats.pool_slot_bytes,
            pool_budget_bytes: stats.pool_budget_bytes,
            target_rss_limit_bytes: stats.target_rss_limit_bytes,
            ios_jetsam_limit_bytes: stats.ios_jetsam_limit_bytes,
        }
    }
}

static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);
static ENGINE_REGISTRY: OnceLock<Mutex<HashMap<usize, EngineState>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<usize, EngineState>> {
    ENGINE_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn handle_key(engine: *mut VmEngine) -> Option<usize> {
    if engine.is_null() {
        None
    } else {
        Some(engine as usize)
    }
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

unsafe fn read_c_str_optional<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(Some)
        .map_err(|_| VM_ERR_INVALID_UTF8)
}

unsafe fn read_c_str_required<'a>(ptr: *const c_char) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(VM_ERR_NULL);
    }
    CStr::from_ptr(ptr).to_str().map_err(|_| VM_ERR_INVALID_UTF8)
}

/// Create a new VeilMesh engine instance.
///
/// `config_json` may be NULL for defaults, or a UTF-8 JSON object with optional fields:
/// `network_id_hex`, `node_name`, `rendezvous_addr`, `packet_pool_capacity`.
/// Returns NULL on invalid configuration or internal failure.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_create(config_json: *const c_char) -> *mut VmEngine {
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = match read_c_str_optional(config_json) {
            Ok(Some(s)) if !s.trim().is_empty() => match serde_json::from_str::<EngineConfig>(s) {
                Ok(parsed) => parsed,
                Err(_) => return std::ptr::null_mut(),
            },
            Ok(_) => EngineConfig::default(),
            Err(_) => return std::ptr::null_mut(),
        };

        let state = match EngineState::new(cfg) {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };

        let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed) as usize;
        if id == 0 {
            return std::ptr::null_mut();
        }
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return std::ptr::null_mut(),
        };
        map.insert(id, state);
        id as *mut VmEngine
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Destroy an engine instance, stopping its Tokio runtime if active.
/// Safe to call with NULL or an already-freed handle.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_free(engine: *mut VmEngine) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return;
        };
        let rt = {
            if let Ok(mut map) = registry().lock() {
                map.remove(&key).and_then(|mut state| {
                    state.running = false;
                    state.packet_pool.release_all();
                    state.runtime.take()
                })
            } else {
                None
            }
        };
        if let Some(runtime) = rt {
            runtime.stop_and_join();
        }
    }));
}

/// Start the engine and its embedded lightweight Tokio runtime.
/// Returns `VM_OK` (0) on success or a negative error code.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_start(engine: *mut VmEngine) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        // Snapshot startup parameters and release lock before spawning runtime
        // so host callbacks (e.g. VmProtectSocketFn) never execute under the registry mutex.
        let start_params = {
            let map = match registry().lock() {
                Ok(guard) => guard,
                Err(_) => return VM_ERR_INTERNAL,
            };
            let Some(state) = map.get(&key) else {
                return VM_ERR_INVALID_HANDLE;
            };
            if state.running {
                return VM_ERR_ALREADY_RUNNING;
            }
            RuntimeStartParams {
                node_id: state.node_keys.node_id(),
                ed25519_secret: *state.node_keys.ed25519_secret_bytes(),
                x25519_secret: *state.node_keys.x25519_secret_bytes(),
                psk: derive_network_psk(&state.network_id),
                listen_addr: state.listen_addr.clone(),
                pool_capacity: state.packet_pool.capacity_slots,
                protect_cb: state.protect_cb,
                packet_flow_cb: state.packet_flow_cb,
                exit_node: state.exit_node,
                discovery_cfg: state.build_discovery_config(),
                discovery_state: Arc::clone(&state.discovery_state),
                has_active_peer: Arc::clone(&state.has_active_peer_flag),
                in_flight_outbound: Arc::clone(&state.in_flight_outbound),
            }
        };

        let runtime = match EngineRuntime::start(start_params) {
            Ok(rt) => rt,
            Err(code) => return code,
        };

        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => {
                runtime.stop_and_join();
                return VM_ERR_INTERNAL;
            }
        };
        let Some(state) = map.get_mut(&key) else {
            drop(map);
            runtime.stop_and_join();
            return VM_ERR_INVALID_HANDLE;
        };
        if state.running {
            drop(map);
            runtime.stop_and_join();
            return VM_ERR_ALREADY_RUNNING;
        }
        state.runtime = Some(runtime);
        state.running = true;
        state.started_at_sec = Some(unix_now_sec());
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Stop the engine, join its embedded Tokio runtime, and release bounded packet pool buffers.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_stop(engine: *mut VmEngine) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let runtime = {
            let mut map = match registry().lock() {
                Ok(guard) => guard,
                Err(_) => return VM_ERR_INTERNAL,
            };
            let Some(state) = map.get_mut(&key) else {
                return VM_ERR_INVALID_HANDLE;
            };
            if !state.running {
                return VM_ERR_NOT_RUNNING;
            }
            state.running = false;
            state.has_active_peer = false;
            state.has_active_peer_flag.store(false, Ordering::Release);
            if let Ok(mut ds) = state.discovery_state.lock() {
                ds.auto_punch_active = false;
                ds.rendezvous_connected = false;
            }
            state.started_at_sec = None;
            state.packet_pool.release_all();
            state.runtime.take()
        };
        if let Some(rt) = runtime {
            rt.stop_and_join();
        }
        if let Ok(map) = registry().lock() {
            if let Some(state) = map.get(&key) {
                state.in_flight_outbound.store(0, Ordering::Release);
            }
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Store a TUN file descriptor handed off from Android `VpnService.detachFd()` or iOS `utun`.
/// Rejects negative descriptors with `VM_ERR_INVALID_ARG`.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_tun_fd(engine: *mut VmEngine, fd: i32) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        if fd < 0 {
            return VM_ERR_INVALID_ARG;
        }
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        state.tun_fd = Some(fd);
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Register or clear the Android `VpnService.protect(fd)` callback hook.
/// Passing NULL (`None`) clears the callback.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_protect_callback(
    engine: *mut VmEngine,
    cb: VmProtectSocketFn,
    user_data: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        state.protect_cb = cb.map(|func| ProtectCallback {
            func,
            user_data: user_data as usize,
        });
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Register or clear the iOS `NEPacketTunnelFlow.writePackets` outbound callback hook.
/// Passing NULL (`None`) clears the callback.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_packet_flow_callback(
    engine: *mut VmEngine,
    cb: VmPacketOutputFn,
    user_data: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        state.packet_flow_cb = cb.map(|func| PacketFlowCallback {
            func,
            user_data: user_data as usize,
        });
        if let Some(ref rt) = state.runtime {
            let _ = rt.try_send_control(RuntimeControl::UpdatePacketFlowCb(state.packet_flow_cb));
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Push an inbound packet from the OS TUN device into the bounded packet pool.
///
/// Returns `VM_ERR_OVERSIZED` if `len > POOL_SLOT_BYTES`, `VM_ERR_POOL_FULL` if the bounded
/// pool has no free slots, or `VM_OK` on acceptance. When a packet-flow callback is
/// registered, the packet is delivered outside the registry lock and the slot is reclaimed.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_push_inbound_packet(
    engine: *mut VmEngine,
    data: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        if data.is_null() {
            return VM_ERR_NULL;
        }
        if len == 0 {
            return VM_ERR_INVALID_ARG;
        }
        if len > POOL_SLOT_BYTES {
            return VM_ERR_OVERSIZED;
        }
        let slice = std::slice::from_raw_parts(data, len);

        enum Dispatch {
            Callback(PacketFlowCallback, Vec<u8>),
            Queued,
            SentToRuntime,
        }

        let delivery = {
            let mut map = match registry().lock() {
                Ok(guard) => guard,
                Err(_) => return VM_ERR_INTERNAL,
            };
            let Some(state) = map.get_mut(&key) else {
                return VM_ERR_INVALID_HANDLE;
            };
            if state.running
                && (state.has_active_peer || state.has_active_peer_flag.load(Ordering::Acquire))
            {
                if let Some(ref rt) = state.runtime {
                    let in_flight = state.in_flight_outbound.load(Ordering::Acquire);
                    if state.packet_pool.in_use.saturating_add(in_flight)
                        >= state.packet_pool.capacity_slots
                    {
                        return VM_ERR_POOL_FULL;
                    }
                    let mut pkt = Vec::with_capacity(slice.len());
                    pkt.extend_from_slice(slice);
                    state.in_flight_outbound.fetch_add(1, Ordering::AcqRel);
                    if let Err(code) = rt.try_send_outbound(pkt) {
                        state.in_flight_outbound.fetch_sub(1, Ordering::Release);
                        return code;
                    }
                    Dispatch::SentToRuntime
                } else {
                    return VM_ERR_NOT_RUNNING;
                }
            } else if let Some(cb) = state.packet_flow_cb {
                match state.packet_pool.alloc_slot(slice) {
                    Ok(slot) => Dispatch::Callback(cb, slot),
                    Err(code) => return code,
                }
            } else {
                if let Err(code) = state.packet_pool.enqueue(slice) {
                    return code;
                }
                Dispatch::Queued
            }
        };

        if let Dispatch::Callback(cb, slot) = delivery {
            (cb.func)(slot.as_ptr(), slot.len(), cb.user_data as *mut c_void);
            if let Ok(mut map) = registry().lock() {
                if let Some(state) = map.get_mut(&key) {
                    state.packet_pool.reclaim_slot(slot);
                }
            }
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Parse and verify a `SignedPolicyDocument` JSON payload via `core-identity` with strict
/// monotonic epoch anti-rollback.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_apply_policy_json(
    engine: *mut VmEngine,
    policy_json: *const c_char,
    root_pubkey_hex: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let policy_str = match read_c_str_required(policy_json) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let root_hex = match read_c_str_required(root_pubkey_hex) {
            Ok(s) => s.trim(),
            Err(code) => return code,
        };
        let root_bytes = match hex::decode(root_hex) {
            Ok(b) => b,
            Err(_) => return VM_ERR_INVALID_ARG,
        };
        let root_pub: [u8; 32] = match root_bytes.try_into() {
            Ok(arr) => arr,
            Err(_) => return VM_ERR_INVALID_ARG,
        };
        let signed: SignedPolicyDocument = match serde_json::from_str(policy_str) {
            Ok(doc) => doc,
            Err(_) => return VM_ERR_INVALID_ARG,
        };

        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };

        if let Err(err) = signed.verify(&root_pub, state.policy_epoch) {
            return match err {
                IdentityError::StaleEpoch { .. } => VM_ERR_STALE_EPOCH,
                _ => VM_ERR_POLICY_INVALID,
            };
        }

        state.policy_epoch = signed.document.epoch;
        if state.network_id != signed.document.network_id {
            state.network_id = signed.document.network_id;
            state.virtual_addrs =
                VirtualAddrs::derive(&state.network_id, &state.node_keys.node_id());
        }
        state.exit_node = signed
            .document
            .exit_policy
            .resolve_exit_for(&state.node_keys.node_id());
        if let Some(ref rt) = state.runtime {
            let _ = rt.try_send_control(RuntimeControl::UpdateExitNode(state.exit_node));
            let revoked: BTreeSet<NodeId> = signed
                .document
                .revoked_nodes
                .iter()
                .filter_map(|s| NodeId::from_hex(s).ok())
                .collect();
            let _ = rt.try_send_control(RuntimeControl::UpdateRevoked(revoked));
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Validate and store a `veilmesh://join?...` URI, updating rendezvous/network configuration.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_join_uri(
    engine: *mut VmEngine,
    join_uri: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let uri_str = match read_c_str_required(join_uri) {
            Ok(s) => s.trim(),
            Err(code) => return code,
        };
        let parsed = match parse_join_uri(uri_str) {
            Ok(p) => p,
            Err(code) => return code,
        };

        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        if let Some(addr) = parsed.rendezvous_addr {
            state.rendezvous_addr = Some(addr);
        }
        if let Some(net_id) = parsed.network_id {
            state.network_id = net_id;
            state.virtual_addrs =
                VirtualAddrs::derive(&state.network_id, &state.node_keys.node_id());
        }
        state.network_key = parsed.network_key;
        state.server_pubkey = parsed.server_pubkey;
        state.short_id = parsed.short_id;
        state.sni = parsed.sni;
        if parsed.stun_server.is_some() {
            state.stun_server = parsed.stun_server;
        }
        state.join_uri = Some(uri_str.to_string());
        if let (Some(ref rt), Some(dcfg)) = (&state.runtime, state.build_discovery_config()) {
            let _ = rt.try_send_control(RuntimeControl::UpdateJoinUri(dcfg));
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Configure or clear the active exit node (64-char hex Ed25519 NodeId).
/// Passing NULL or empty string clears the exit node.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_set_exit_node(
    engine: *mut VmEngine,
    exit_node_hex: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        let parsed_exit = match read_c_str_optional(exit_node_hex) {
            Ok(Some(s)) if !s.trim().is_empty() => match NodeId::from_hex(s.trim()) {
                Ok(id) => Some(id),
                Err(_) => return VM_ERR_INVALID_ARG,
            },
            Ok(_) => None,
            Err(code) => return code,
        };

        let mut map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get_mut(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        state.exit_node = parsed_exit;
        if let Some(ref rt) = state.runtime {
            let _ = rt.try_send_control(RuntimeControl::UpdateExitNode(state.exit_node));
        }
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Serialize the current engine status as a heap-allocated UTF-8 JSON C string.
/// Caller must release the returned pointer with `vm_string_free`.
/// Returns NULL on invalid/null handle.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_status_json(engine: *mut VmEngine) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return std::ptr::null_mut();
        };
        let status = {
            let map = match registry().lock() {
                Ok(guard) => guard,
                Err(_) => return std::ptr::null_mut(),
            };
            let Some(state) = map.get(&key) else {
                return std::ptr::null_mut();
            };
            state.status()
        };
        let json = match serde_json::to_string(&status) {
            Ok(j) => j,
            Err(_) => return std::ptr::null_mut(),
        };
        match CString::new(json) {
            Ok(cs) => cs.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Write bounded memory statistics for the engine into `out_stats`.
#[no_mangle]
pub unsafe extern "C" fn vm_engine_memory_stats(
    engine: *mut VmEngine,
    out_stats: *mut VmMemoryStats,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(key) = handle_key(engine) else {
            return VM_ERR_NULL;
        };
        if out_stats.is_null() {
            return VM_ERR_NULL;
        }
        let map = match registry().lock() {
            Ok(guard) => guard,
            Err(_) => return VM_ERR_INTERNAL,
        };
        let Some(state) = map.get(&key) else {
            return VM_ERR_INVALID_HANDLE;
        };
        *out_stats = state.memory_stats();
        VM_OK
    }))
    .unwrap_or(VM_ERR_INTERNAL)
}

/// Free a C string previously returned by `vm_engine_status_json`. Safe on NULL.
#[no_mangle]
pub unsafe extern "C" fn vm_string_free(s: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !s.is_null() {
            drop(CString::from_raw(s));
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_identity::{ExitMode, NodeEntry, NodeRole, PolicyDocument};

    unsafe fn take_status_json(engine: *mut VmEngine) -> serde_json::Value {
        let raw = vm_engine_status_json(engine);
        assert!(!raw.is_null(), "expected non-null status JSON");
        let text = CStr::from_ptr(raw).to_str().expect("utf8").to_string();
        vm_string_free(raw);
        serde_json::from_str(&text).expect("valid json")
    }

    #[test]
    fn runtime_start_stop_restart_lifecycle() {
        let root = RootKeyPair::generate();
        let exit_node = NodeKeyPair::generate();
        let cfg = serde_json::json!({
            "network_id_hex": root.network_id().to_hex(),
            "node_name": "test-iphone",
            "rendezvous_addr": "127.0.0.1:443",
            "packet_pool_capacity": 128
        });
        let cfg_c = CString::new(cfg.to_string()).unwrap();
        let exit_c = CString::new(exit_node.node_id().to_hex()).unwrap();

        unsafe {
            let engine = vm_engine_create(cfg_c.as_ptr());
            assert!(!engine.is_null());

            let initial = take_status_json(engine);
            assert_eq!(initial["state"], "stopped");
            assert_eq!(initial["runtime_active"], false);
            assert_eq!(initial["node_name"], "test-iphone");
            assert!(initial["virtual_ipv4"].as_str().unwrap().starts_with("100."));
            assert!(initial["virtual_ipv6"].as_str().unwrap().starts_with("fd"));
            assert!(initial["exit_node"].is_null());

            assert_eq!(vm_engine_set_exit_node(engine, exit_c.as_ptr()), VM_OK);
            assert_eq!(vm_engine_start(engine), VM_OK);
            assert_eq!(vm_engine_start(engine), VM_ERR_ALREADY_RUNNING);

            let running = take_status_json(engine);
            assert_eq!(running["state"], "running");
            assert_eq!(running["runtime_active"], true);
            assert_eq!(running["exit_node"], exit_node.node_id().to_hex());
            assert!(running["started_at_sec"].as_u64().is_some());

            let mut stats = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_capacity_slots, 128);
            assert_eq!(stats.pool_slot_bytes, POOL_SLOT_BYTES);
            assert_eq!(stats.pool_budget_bytes, 128 * POOL_SLOT_BYTES);
            assert!(stats.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            assert_eq!(stats.ios_jetsam_limit_bytes, IOS_JETSAM_LIMIT_BYTES);

            // Clear exit node.
            assert_eq!(vm_engine_set_exit_node(engine, std::ptr::null()), VM_OK);
            let cleared = take_status_json(engine);
            assert!(cleared["exit_node"].is_null());

            // Stop & verify runtime stopped cleanly.
            assert_eq!(vm_engine_stop(engine), VM_OK);
            assert_eq!(vm_engine_stop(engine), VM_ERR_NOT_RUNNING);
            let stopped = take_status_json(engine);
            assert_eq!(stopped["state"], "stopped");
            assert_eq!(stopped["runtime_active"], false);

            // Restart cleanly.
            assert_eq!(vm_engine_start(engine), VM_OK);
            let restarted = take_status_json(engine);
            assert_eq!(restarted["state"], "running");
            assert_eq!(restarted["runtime_active"], true);

            // Free while running must cleanly stop & join runtime without panicking.
            vm_engine_free(engine);
            vm_engine_free(engine);
            assert_eq!(vm_engine_start(engine), VM_ERR_INVALID_HANDLE);
            assert!(vm_engine_status_json(engine).is_null());
        }
    }

    #[test]
    fn tun_fd_validation_and_protect_callback() {
        unsafe extern "C" fn dummy_protect(fd: i32, user_data: *mut c_void) -> i32 {
            let out = user_data as *mut i32;
            *out = fd;
            VM_OK
        }

        unsafe {
            assert_eq!(vm_engine_set_tun_fd(std::ptr::null_mut(), 5), VM_ERR_NULL);
            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());

            assert_eq!(vm_engine_set_tun_fd(engine, -1), VM_ERR_INVALID_ARG);
            assert_eq!(vm_engine_set_tun_fd(engine, -100), VM_ERR_INVALID_ARG);
            assert!(take_status_json(engine)["tun_fd"].is_null());

            assert_eq!(vm_engine_set_tun_fd(engine, 42), VM_OK);
            assert_eq!(take_status_json(engine)["tun_fd"], 42);

            let mut captured_fd: i32 = -1;
            assert_eq!(
                vm_engine_set_protect_callback(
                    engine,
                    Some(dummy_protect),
                    (&mut captured_fd as *mut i32).cast::<c_void>(),
                ),
                VM_OK
            );
            assert_eq!(
                vm_engine_set_protect_callback(engine, None, std::ptr::null_mut()),
                VM_OK
            );
            vm_engine_free(engine);
        }
    }

    #[test]
    fn push_inbound_packet_bounded_overflow_and_callback() {
        struct Capture {
            packets: Vec<Vec<u8>>,
        }
        unsafe extern "C" fn on_packet(data: *const u8, len: usize, user_data: *mut c_void) {
            let cap = &mut *(user_data as *mut Capture);
            let bytes = std::slice::from_raw_parts(data, len).to_vec();
            cap.packets.push(bytes);
        }

        let cfg = serde_json::json!({ "packet_pool_capacity": 3 });
        let cfg_c = CString::new(cfg.to_string()).unwrap();

        unsafe {
            let engine = vm_engine_create(cfg_c.as_ptr());
            assert!(!engine.is_null());

            let pkt = [0x45u8, 0x00, 0x00, 0x1c, 0xde, 0xad];
            assert_eq!(
                vm_engine_push_inbound_packet(engine, std::ptr::null(), 4),
                VM_ERR_NULL
            );
            assert_eq!(
                vm_engine_push_inbound_packet(engine, pkt.as_ptr(), 0),
                VM_ERR_INVALID_ARG
            );
            let oversized = vec![0xAAu8; POOL_SLOT_BYTES + 1];
            assert_eq!(
                vm_engine_push_inbound_packet(engine, oversized.as_ptr(), oversized.len()),
                VM_ERR_OVERSIZED
            );

            // Without callback, packets fill the bounded pool and then return VM_ERR_POOL_FULL.
            assert_eq!(
                vm_engine_push_inbound_packet(engine, pkt.as_ptr(), pkt.len()),
                VM_OK
            );
            assert_eq!(
                vm_engine_push_inbound_packet(engine, pkt.as_ptr(), pkt.len()),
                VM_OK
            );
            assert_eq!(
                vm_engine_push_inbound_packet(engine, pkt.as_ptr(), pkt.len()),
                VM_OK
            );
            assert_eq!(
                vm_engine_push_inbound_packet(engine, pkt.as_ptr(), pkt.len()),
                VM_ERR_POOL_FULL
            );

            let mut stats = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_in_use_slots, 3);
            assert_eq!(stats.pool_capacity_slots, 3);

            // Reset pool via start/stop.
            assert_eq!(vm_engine_start(engine), VM_OK);
            assert_eq!(vm_engine_stop(engine), VM_OK);
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_in_use_slots, 0);

            // With callback registered, packets are delivered and slots reclaimed immediately.
            let mut capture = Capture {
                packets: Vec::new(),
            };
            assert_eq!(
                vm_engine_set_packet_flow_callback(
                    engine,
                    Some(on_packet),
                    (&mut capture as *mut Capture).cast::<c_void>(),
                ),
                VM_OK
            );
            for i in 0..10u8 {
                let payload = [i, i.wrapping_add(1), 0x42];
                assert_eq!(
                    vm_engine_push_inbound_packet(engine, payload.as_ptr(), payload.len()),
                    VM_OK
                );
            }
            assert_eq!(capture.packets.len(), 10);
            assert_eq!(capture.packets[0], vec![0, 1, 0x42]);
            assert_eq!(capture.packets[9], vec![9, 10, 0x42]);

            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_in_use_slots, 0);

            vm_engine_free(engine);
        }
    }

    #[test]
    fn apply_policy_json_valid_and_anti_rollback_and_tamper() {
        let root = RootKeyPair::generate();
        let wrong_root = RootKeyPair::generate();
        let exit_node = NodeKeyPair::generate();
        let root_hex = CString::new(hex::encode(root.public_key())).unwrap();
        let wrong_hex = CString::new(hex::encode(wrong_root.public_key())).unwrap();

        let make_policy_json = |epoch: u64| {
            let mut doc = PolicyDocument::new(root.network_id(), epoch, 1_700_000_000 + epoch);
            doc.nodes.push(NodeEntry {
                node_id: exit_node.node_id(),
                x25519_pub: exit_node.x25519_public(),
                name: "openwrt-home".into(),
                roles: vec![NodeRole::ExitNode],
            });
            doc.exit_policy.default_exit_node = Some(exit_node.node_id());
            doc.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;
            let signed = doc.sign(&root).expect("sign");
            serde_json::to_string(&signed).expect("json")
        };

        unsafe {
            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());

            let p2 = CString::new(make_policy_json(2)).unwrap();
            let p1 = CString::new(make_policy_json(1)).unwrap();
            let p2_dup = CString::new(make_policy_json(2)).unwrap();
            let p3 = CString::new(make_policy_json(3)).unwrap();
            let bad_json = CString::new("{invalid").unwrap();
            let bad_hex = CString::new("zzzz").unwrap();

            assert_eq!(
                vm_engine_apply_policy_json(engine, std::ptr::null(), root_hex.as_ptr()),
                VM_ERR_NULL
            );
            assert_eq!(
                vm_engine_apply_policy_json(engine, bad_json.as_ptr(), root_hex.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_apply_policy_json(engine, p2.as_ptr(), bad_hex.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_apply_policy_json(engine, p2.as_ptr(), wrong_hex.as_ptr()),
                VM_ERR_POLICY_INVALID
            );

            // Accept epoch 2.
            assert_eq!(
                vm_engine_apply_policy_json(engine, p2.as_ptr(), root_hex.as_ptr()),
                VM_OK
            );
            let status = take_status_json(engine);
            assert_eq!(status["policy_epoch"], 2);
            assert_eq!(status["network_id"], root.network_id().to_hex());
            assert_eq!(status["exit_node"], exit_node.node_id().to_hex());

            // Reject duplicate and older epochs (strict monotonic anti-rollback).
            assert_eq!(
                vm_engine_apply_policy_json(engine, p2_dup.as_ptr(), root_hex.as_ptr()),
                VM_ERR_STALE_EPOCH
            );
            assert_eq!(
                vm_engine_apply_policy_json(engine, p1.as_ptr(), root_hex.as_ptr()),
                VM_ERR_STALE_EPOCH
            );

            // Accept epoch 3.
            assert_eq!(
                vm_engine_apply_policy_json(engine, p3.as_ptr(), root_hex.as_ptr()),
                VM_OK
            );
            assert_eq!(take_status_json(engine)["policy_epoch"], 3);

            // Reject tampered payload.
            let mut tampered: serde_json::Value =
                serde_json::from_str(&make_policy_json(4)).unwrap();
            tampered["document"]["epoch"] = serde_json::json!(99);
            let tampered_c = CString::new(tampered.to_string()).unwrap();
            assert_eq!(
                vm_engine_apply_policy_json(engine, tampered_c.as_ptr(), root_hex.as_ptr()),
                VM_ERR_POLICY_INVALID
            );
            assert_eq!(take_status_json(engine)["policy_epoch"], 3);

            vm_engine_free(engine);
        }
    }

    #[test]
    fn set_join_uri_validation() {
        let root = RootKeyPair::generate();
        let valid_uri = format!(
            "veilmesh://join?rendezvous=relay.example.com:443&network={}&token=abc123",
            root.network_id().to_hex()
        );
        let valid_c = CString::new(valid_uri.as_str()).unwrap();
        let wrong_scheme = CString::new("https://example.com/join?rendezvous=a:443").unwrap();
        let empty_query = CString::new("veilmesh://join?").unwrap();
        let bad_pair = CString::new("veilmesh://join?novalue").unwrap();
        let unknown_only = CString::new("veilmesh://join?foo=bar").unwrap();
        let bad_net = CString::new("veilmesh://join?network=not-hex").unwrap();

        unsafe {
            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());

            assert_eq!(vm_engine_set_join_uri(engine, std::ptr::null()), VM_ERR_NULL);
            assert_eq!(
                vm_engine_set_join_uri(engine, wrong_scheme.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_set_join_uri(engine, empty_query.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_set_join_uri(engine, bad_pair.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_set_join_uri(engine, unknown_only.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_set_join_uri(engine, bad_net.as_ptr()),
                VM_ERR_INVALID_ARG
            );

            assert_eq!(vm_engine_set_join_uri(engine, valid_c.as_ptr()), VM_OK);
            let status = take_status_json(engine);
            assert_eq!(status["rendezvous_addr"], "relay.example.com:443");
            assert_eq!(status["network_id"], root.network_id().to_hex());
            assert_eq!(status["join_uri"], valid_uri);

            vm_engine_free(engine);
        }
    }

    #[test]
    fn null_pointer_and_invalid_input_safety() {
        unsafe {
            assert_eq!(vm_engine_start(std::ptr::null_mut()), VM_ERR_NULL);
            assert_eq!(vm_engine_stop(std::ptr::null_mut()), VM_ERR_NULL);
            assert_eq!(
                vm_engine_set_exit_node(std::ptr::null_mut(), std::ptr::null()),
                VM_ERR_NULL
            );
            assert!(vm_engine_status_json(std::ptr::null_mut()).is_null());
            assert_eq!(
                vm_engine_memory_stats(std::ptr::null_mut(), std::ptr::null_mut()),
                VM_ERR_NULL
            );
            vm_engine_free(std::ptr::null_mut());
            vm_string_free(std::ptr::null_mut());

            let bad_cfg = CString::new("{not-json").unwrap();
            assert!(vm_engine_create(bad_cfg.as_ptr()).is_null());

            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());
            let bad_exit = CString::new("not-hex").unwrap();
            assert_eq!(
                vm_engine_set_exit_node(engine, bad_exit.as_ptr()),
                VM_ERR_INVALID_ARG
            );
            assert_eq!(
                vm_engine_memory_stats(engine, std::ptr::null_mut()),
                VM_ERR_NULL
            );
            vm_engine_free(engine);
        }
    }

    #[test]
    fn packet_pool_capacity_is_bounded() {
        let cfg = serde_json::json!({ "packet_pool_capacity": 999999 });
        let cfg_c = CString::new(cfg.to_string()).unwrap();
        unsafe {
            let engine = vm_engine_create(cfg_c.as_ptr());
            assert!(!engine.is_null());
            let mut stats = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
            assert_eq!(stats.pool_capacity_slots, MAX_POOL_CAPACITY_SLOTS);
            assert!(stats.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            vm_engine_free(engine);
        }
    }

    #[test]
    fn protect_callback_is_triggered_on_start_and_enforces_failure() {
        use std::sync::atomic::AtomicI32;

        struct ProtectState {
            calls: AtomicUsize,
            last_fd: AtomicI32,
            return_code: i32,
        }

        unsafe extern "C" fn on_protect(fd: i32, user_data: *mut c_void) -> i32 {
            let st = &*(user_data as *const ProtectState);
            st.calls.fetch_add(1, Ordering::AcqRel);
            st.last_fd.store(fd, Ordering::Release);
            st.return_code
        }

        unsafe {
            let engine = vm_engine_create(std::ptr::null());
            assert!(!engine.is_null());

            let ok_state = ProtectState {
                calls: AtomicUsize::new(0),
                last_fd: AtomicI32::new(-1),
                return_code: VM_OK,
            };
            assert_eq!(
                vm_engine_set_protect_callback(
                    engine,
                    Some(on_protect),
                    (&ok_state as *const ProtectState) as *mut c_void,
                ),
                VM_OK
            );
            assert_eq!(vm_engine_start(engine), VM_OK);
            assert_eq!(ok_state.calls.load(Ordering::Acquire), 1);
            assert!(ok_state.last_fd.load(Ordering::Acquire) >= 0);

            let status = take_status_json(engine);
            assert!(status["udp_listen_addr"].as_str().is_some());
            assert_eq!(vm_engine_stop(engine), VM_OK);

            // Non-zero return from protect must fail startup cleanly (anti-loop).
            let fail_state = ProtectState {
                calls: AtomicUsize::new(0),
                last_fd: AtomicI32::new(-1),
                return_code: -99,
            };
            assert_eq!(
                vm_engine_set_protect_callback(
                    engine,
                    Some(on_protect),
                    (&fail_state as *const ProtectState) as *mut c_void,
                ),
                VM_OK
            );
            assert_eq!(vm_engine_start(engine), VM_ERR_INTERNAL);
            assert_eq!(fail_state.calls.load(Ordering::Acquire), 1);
            let stopped = take_status_json(engine);
            assert_eq!(stopped["state"], "stopped");
            assert_eq!(stopped["runtime_active"], false);
            assert!(stopped["udp_listen_addr"].is_null());

            vm_engine_free(engine);
        }
    }

    #[test]
    fn dual_engine_real_udp_obfudp_bidirectional_data_plane() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct RxChannel {
            tx: Mutex<mpsc::Sender<Vec<u8>>>,
        }

        unsafe extern "C" fn on_udp_decrypted(data: *const u8, len: usize, user_data: *mut c_void) {
            let ch = &*(user_data as *const RxChannel);
            let bytes = std::slice::from_raw_parts(data, len).to_vec();
            if let Ok(tx) = ch.tx.lock() {
                let _ = tx.send(bytes);
            }
        }

        let root = RootKeyPair::generate();
        let cfg = serde_json::json!({
            "network_id_hex": root.network_id().to_hex(),
            "node_name": "peer",
            "listen_addr": "127.0.0.1:0",
            "packet_pool_capacity": 64
        });
        let cfg_c = CString::new(cfg.to_string()).unwrap();

        let (tx_a, rx_a) = mpsc::channel::<Vec<u8>>();
        let (tx_b, rx_b) = mpsc::channel::<Vec<u8>>();
        let ch_a = RxChannel { tx: Mutex::new(tx_a) };
        let ch_b = RxChannel { tx: Mutex::new(tx_b) };

        unsafe {
            let eng_a = vm_engine_create(cfg_c.as_ptr());
            let eng_b = vm_engine_create(cfg_c.as_ptr());
            assert!(!eng_a.is_null() && !eng_b.is_null());

            assert_eq!(
                vm_engine_set_packet_flow_callback(
                    eng_a,
                    Some(on_udp_decrypted),
                    (&ch_a as *const RxChannel) as *mut c_void,
                ),
                VM_OK
            );
            assert_eq!(
                vm_engine_set_packet_flow_callback(
                    eng_b,
                    Some(on_udp_decrypted),
                    (&ch_b as *const RxChannel) as *mut c_void,
                ),
                VM_OK
            );

            assert_eq!(vm_engine_start(eng_a), VM_OK);
            assert_eq!(vm_engine_start(eng_b), VM_OK);

            // Extract real bound UDP addresses and node identities from both engines.
            let (node_a, xpub_a, addr_a, node_b, xpub_b, addr_b) = {
                let map = registry().lock().unwrap();
                let sa = map.get(&(eng_a as usize)).unwrap();
                let sb = map.get(&(eng_b as usize)).unwrap();
                (
                    sa.node_keys.node_id(),
                    sa.node_keys.x25519_public(),
                    sa.runtime.as_ref().unwrap().listen_addr,
                    sb.node_keys.node_id(),
                    sb.node_keys.x25519_public(),
                    sb.runtime.as_ref().unwrap().listen_addr,
                )
            };

            // Register peers and trigger Noise-IK ObfUDP v2 handshake from A -> B.
            {
                let mut map = registry().lock().unwrap();
                let sb = map.get_mut(&(eng_b as usize)).unwrap();
                sb.has_active_peer = true;
                assert!(sb.runtime.as_ref().unwrap().try_send_control(
                    RuntimeControl::RegisterPeer {
                        node_id: node_a,
                        x25519_pub: xpub_a,
                        addr: addr_a,
                        initiate_handshake: false,
                    }
                ));

                let sa = map.get_mut(&(eng_a as usize)).unwrap();
                sa.has_active_peer = true;
                assert!(sa.runtime.as_ref().unwrap().try_send_control(
                    RuntimeControl::RegisterPeer {
                        node_id: node_b,
                        x25519_pub: xpub_b,
                        addr: addr_b,
                        initiate_handshake: true,
                    }
                ));
            }

            // Wait briefly for Noise-IK msg1/msg2 handshake completion over loopback UDP.
            std::thread::sleep(Duration::from_millis(80));

            // Push plaintext IP-like packet A -> B; verify B's VmPacketOutputFn receives it.
            let pkt_ab = b"\x45\x00\x00\x20veilmesh-a-to-b-encrypted";
            assert_eq!(
                vm_engine_push_inbound_packet(eng_a, pkt_ab.as_ptr(), pkt_ab.len()),
                VM_OK
            );
            let got_b = rx_b
                .recv_timeout(Duration::from_secs(2))
                .expect("B must receive decrypted packet from A over real UDP");
            assert_eq!(got_b, pkt_ab);

            // Reverse direction B -> A.
            let pkt_ba = b"\x45\x00\x00\x20veilmesh-b-to-a-reply";
            assert_eq!(
                vm_engine_push_inbound_packet(eng_b, pkt_ba.as_ptr(), pkt_ba.len()),
                VM_OK
            );
            let got_a = rx_a
                .recv_timeout(Duration::from_secs(2))
                .expect("A must receive decrypted reply from B over real UDP");
            assert_eq!(got_a, pkt_ba);

            // Pool counters must return to zero once packets are pumped out.
            std::thread::sleep(Duration::from_millis(30));
            let mut stats_a = VmMemoryStats::default();
            let mut stats_b = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(eng_a, &mut stats_a), VM_OK);
            assert_eq!(vm_engine_memory_stats(eng_b, &mut stats_b), VM_OK);
            assert_eq!(stats_a.pool_in_use_slots, 0);
            assert_eq!(stats_b.pool_in_use_slots, 0);

            vm_engine_free(eng_a);
            vm_engine_free(eng_b);
        }
    }

    #[test]
    fn repeated_start_stop_destroy_zero_leak() {
        let cfg = serde_json::json!({
            "listen_addr": "127.0.0.1:0",
            "packet_pool_capacity": 32
        });
        let cfg_c = CString::new(cfg.to_string()).unwrap();

        unsafe {
            for _ in 0..8 {
                let engine = vm_engine_create(cfg_c.as_ptr());
                assert!(!engine.is_null());

                for _ in 0..3 {
                    assert_eq!(vm_engine_start(engine), VM_OK);
                    let running = take_status_json(engine);
                    assert_eq!(running["runtime_active"], true);
                    assert!(running["udp_listen_addr"].as_str().is_some());

                    assert_eq!(vm_engine_stop(engine), VM_OK);
                    let stopped = take_status_json(engine);
                    assert_eq!(stopped["runtime_active"], false);
                    assert!(stopped["udp_listen_addr"].is_null());

                    let mut stats = VmMemoryStats::default();
                    assert_eq!(vm_engine_memory_stats(engine, &mut stats), VM_OK);
                    assert_eq!(stats.pool_in_use_slots, 0);
                    assert_eq!(stats.pool_allocated_bytes, 0);
                }

                // Destroy while stopped, then confirm handle removed cleanly.
                let key = engine as usize;
                vm_engine_free(engine);
                vm_engine_free(engine);
                assert!(!registry().lock().unwrap().contains_key(&key));
            }
        }
    }

    #[test]
    fn join_uri_auto_punch_and_obfudp_loopback() {
        use std::sync::mpsc;

        struct RxChannel {
            tx: Mutex<mpsc::Sender<Vec<u8>>>,
        }

        unsafe extern "C" fn on_decrypted(data: *const u8, len: usize, user_data: *mut c_void) {
            let ch = &*(user_data as *const RxChannel);
            let bytes = std::slice::from_raw_parts(data, len).to_vec();
            if let Ok(tx) = ch.tx.lock() {
                let _ = tx.send(bytes);
            }
        }

        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        let nk = [0x42u8; 32];
        let spk = [0x11u8; 32];
        let sid = *b"vmsid001";
        let join_uri = format!(
            "veilmesh://join?net={}&rdv=127.0.0.1:1&sid={}&spk={}&nk={}&sni=example.com&token=loop",
            net_id.to_hex(),
            hex::encode(sid),
            hex::encode(spk),
            hex::encode(nk),
        );
        let join_c = CString::new(join_uri).unwrap();
        let cfg = serde_json::json!({
            "network_id_hex": net_id.to_hex(),
            "node_name": "autopunch-node",
            "listen_addr": "127.0.0.1:0",
            "packet_pool_capacity": 64
        });
        let cfg_c = CString::new(cfg.to_string()).unwrap();

        let (tx_a, rx_a) = mpsc::channel::<Vec<u8>>();
        let (tx_b, rx_b) = mpsc::channel::<Vec<u8>>();
        let ch_a = RxChannel { tx: Mutex::new(tx_a) };
        let ch_b = RxChannel { tx: Mutex::new(tx_b) };

        unsafe {
            let eng_a = vm_engine_create(cfg_c.as_ptr());
            let eng_b = vm_engine_create(cfg_c.as_ptr());
            assert!(!eng_a.is_null() && !eng_b.is_null());

            assert_eq!(
                vm_engine_set_packet_flow_callback(
                    eng_a,
                    Some(on_decrypted),
                    (&ch_a as *const RxChannel) as *mut c_void,
                ),
                VM_OK
            );
            assert_eq!(
                vm_engine_set_packet_flow_callback(
                    eng_b,
                    Some(on_decrypted),
                    (&ch_b as *const RxChannel) as *mut c_void,
                ),
                VM_OK
            );

            // Set join URI before start on A, and while running on B (UpdateJoinUri).
            assert_eq!(vm_engine_set_join_uri(eng_a, join_c.as_ptr()), VM_OK);
            assert_eq!(vm_engine_start(eng_a), VM_OK);
            assert_eq!(vm_engine_start(eng_b), VM_OK);
            assert_eq!(vm_engine_set_join_uri(eng_b, join_c.as_ptr()), VM_OK);

            // Wait briefly for auto_discovery_task to activate on both engines.
            let mut active_a = false;
            let mut active_b = false;
            for _ in 0..40 {
                let sa = take_status_json(eng_a);
                let sb = take_status_json(eng_b);
                active_a = sa["auto_punch_active"].as_bool().unwrap_or(false);
                active_b = sb["auto_punch_active"].as_bool().unwrap_or(false);
                if active_a && active_b {
                    assert!(sa["virtual_ipv4"].as_str().unwrap().starts_with("100."));
                    assert!(sa["virtual_ipv6"].as_str().unwrap().starts_with("fd"));
                    assert!(sa["nat_type"].as_str().is_some());
                    assert_eq!(sa["rendezvous_connected"], false);
                    assert!(sa["pool_budget_bytes"].as_u64().unwrap() < TARGET_RSS_LIMIT_BYTES as u64);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(active_a, "engine A auto_punch_active should be true");
            assert!(active_b, "engine B auto_punch_active should be true");

            // Confirm obf-punch wire format carries zero plaintext VMP1 magic.
            let punch_key = derive_punch_probe_key(net_id.as_bytes(), Some(&nk));
            let sample_token = [0x99u8; 16];
            let wire_probe = build_obf_punch_probe(&punch_key, PROBE_KIND_SYN, &sample_token);
            assert!(
                !wire_probe.windows(4).any(|w| w == b"VMP1"),
                "obf-punch probe must not contain plaintext VMP1"
            );
            assert_eq!(
                decode_obf_punch_probe(&punch_key, &wire_probe),
                Some((PROBE_KIND_SYN, sample_token))
            );

            // Trigger obf-punch SYN from A -> B; B replies with obfuscated ACK,
            // A automatically initiates ObfUDP v3 Noise_IK handshake on ACK receipt.
            let (node_b, xpub_b, addr_b) = {
                let map = registry().lock().unwrap();
                let sb = map.get(&(eng_b as usize)).unwrap();
                (
                    sb.node_keys.node_id(),
                    sb.node_keys.x25519_public(),
                    sb.runtime.as_ref().unwrap().listen_addr,
                )
            };
            {
                let map = registry().lock().unwrap();
                let sa = map.get(&(eng_a as usize)).unwrap();
                assert!(sa.runtime.as_ref().unwrap().try_send_control(
                    RuntimeControl::SendObfPunch {
                        node_id: node_b,
                        x25519_pub: xpub_b,
                        addr: addr_b,
                    }
                ));
            }

            // Wait for obf-punch SYN/ACK + Noise_IK handshake completion over loopback.
            std::thread::sleep(Duration::from_millis(120));

            let pkt_ab = b"\x45\x00\x00\x24veilmesh-autopunch-a-to-b";
            assert_eq!(
                vm_engine_push_inbound_packet(eng_a, pkt_ab.as_ptr(), pkt_ab.len()),
                VM_OK
            );
            let got_b = rx_b
                .recv_timeout(Duration::from_secs(2))
                .expect("B must receive encrypted IP packet after obf-punch handshake");
            assert_eq!(got_b, pkt_ab);

            // Verify reverse direction B -> A also works cleanly.
            let (node_a, xpub_a, addr_a) = {
                let map = registry().lock().unwrap();
                let sa = map.get(&(eng_a as usize)).unwrap();
                (
                    sa.node_keys.node_id(),
                    sa.node_keys.x25519_public(),
                    sa.runtime.as_ref().unwrap().listen_addr,
                )
            };
            {
                let map = registry().lock().unwrap();
                let sb = map.get(&(eng_b as usize)).unwrap();
                assert!(sb.runtime.as_ref().unwrap().try_send_control(
                    RuntimeControl::RegisterPeer {
                        node_id: node_a,
                        x25519_pub: xpub_a,
                        addr: addr_a,
                        initiate_handshake: false,
                    }
                ));
            }
            let pkt_ba = b"\x45\x00\x00\x24veilmesh-autopunch-b-to-a";
            assert_eq!(
                vm_engine_push_inbound_packet(eng_b, pkt_ba.as_ptr(), pkt_ba.len()),
                VM_OK
            );
            let got_a = rx_a
                .recv_timeout(Duration::from_secs(2))
                .expect("A must receive encrypted reply from B over loopback");
            assert_eq!(got_a, pkt_ba);

            // Check memory budget and clean pool counters.
            std::thread::sleep(Duration::from_millis(30));
            let mut stats_a = VmMemoryStats::default();
            let mut stats_b = VmMemoryStats::default();
            assert_eq!(vm_engine_memory_stats(eng_a, &mut stats_a), VM_OK);
            assert_eq!(vm_engine_memory_stats(eng_b, &mut stats_b), VM_OK);
            assert!(stats_a.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            assert!(stats_b.pool_budget_bytes < TARGET_RSS_LIMIT_BYTES);
            assert_eq!(stats_a.pool_in_use_slots, 0);
            assert_eq!(stats_b.pool_in_use_slots, 0);

            vm_engine_free(eng_a);
            vm_engine_free(eng_b);
        }
    }
}
