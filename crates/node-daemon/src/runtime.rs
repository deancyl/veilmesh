//! Live bidirectional data-plane runtime bridging `TunDevice`, marked `UdpSocket`,
//! `core_obfudp::SessionTable` (v2), and `core_mesh::MeshRouter`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use core_identity::{ExitPolicy, NetworkId, NodeId, VirtualAddrs};
use core_mesh::{ExitResolver, MeshRouter};
use core_obfudp::{FrameType, ObfConfig, RelayPacket, SessionTable};
use core_tun::TunDevice;
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

/// Default hop limit for domestic `FrameType::RelayForward` packets.
pub const DEFAULT_RELAY_TTL: u8 = 8;

/// Interval for pruning expired draining rekey slots from `SessionTable`.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// Snapshot of live data-plane counters exposed by `GET /api/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeMetricsSnapshot {
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub relayed_packets: u64,
    pub roamed_events: u64,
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
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
            rtt_ewma_ms: self.rtt_ewma_ms.load(Ordering::Relaxed),
        }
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
}

impl SharedDataPlane {
    pub fn new(local_node_id: NodeId, network_id: NetworkId, virtual_addrs: VirtualAddrs) -> Self {
        let obf_cfg = ObfConfig::derive_from_psk(network_id.as_bytes());
        let mut ip_map = HashMap::new();
        ip_map.insert(IpAddr::V4(virtual_addrs.ipv4), local_node_id);
        ip_map.insert(IpAddr::V6(virtual_addrs.ipv6), local_node_id);

        Self {
            sessions: Arc::new(Mutex::new(SessionTable::new(obf_cfg))),
            router: Arc::new(RwLock::new(MeshRouter::new(local_node_id))),
            exit_resolver: Arc::new(RwLock::new(ExitResolver::new(ExitPolicy::default()))),
            ip_to_node: Arc::new(RwLock::new(ip_map)),
            revoked_nodes: Arc::new(RwLock::new(BTreeSet::new())),
            metrics: Arc::new(RuntimeMetrics::new()),
        }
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
                            &plane.sessions,
                            &plane.router,
                            &plane.metrics,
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
            if let Err(e) = udp_sock.send_to(&frame, peer_addr).await {
                trace!(error = %e, %peer_addr, "Failed to send ObfUDP frame");
                return;
            }
            plane.metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
            let mut r = plane.router.write().await;
            r.record_link_sent(local_node_id, next_hop, !route.via_relay);
        }
        Err(e) => {
            trace!(error = %e, %next_hop, "No active ObfUDP session for next hop");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_inbound<T: TunDevice>(
    raw: &[u8],
    src_addr: SocketAddr,
    local_node_id: NodeId,
    tun: &mut T,
    udp_sock: &UdpSocket,
    sessions: &Arc<Mutex<SessionTable>>,
    router: &Arc<RwLock<MeshRouter>>,
    metrics: &RuntimeMetrics,
) {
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
    if pkt.roamed {
        metrics.roamed_events.fetch_add(1, Ordering::Relaxed);
        debug!(peer = %NodeId::from_bytes(pkt.peer_id), new_addr = %pkt.peer_addr, "Authenticated NAT roaming updated peer endpoint");
    }

    let sender_node = NodeId::from_bytes(pkt.peer_id);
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

            let target_node = NodeId::from_bytes(relay.target_node_id);
            if target_node == local_node_id {
                if let Err(e) = tun.write_packet(&relay.payload).await {
                    debug!(error = %e, "TUN write_packet failed for delivered relay payload");
                }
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
                    if let Err(e) = udp_sock.send_to(&frame, dst_addr).await {
                        trace!(error = %e, %dst_addr, "Failed to forward RelayForward frame");
                        return;
                    }
                    metrics.relayed_packets.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    trace!(error = %e, %next_hop, "No active session for relay next hop");
                }
            }
        }
        FrameType::Keepalive | FrameType::Control | FrameType::ReflectProbe => {}
    }
}
