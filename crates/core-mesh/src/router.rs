use std::cmp::Ordering;
use std::collections::{BTreeSet, BinaryHeap, HashMap, VecDeque};

use core_identity::NodeId;
use serde::{Deserialize, Serialize};

/// Classification used to enforce domestic-only multi-hop routing invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeClass {
    /// Regular domestic client peer.
    DomesticPeer,
    /// Domestic relay node (e.g. an always-on OpenWrt router).
    DomesticRelay,
    /// Overseas rendezvous server: MUST NOT carry domestic mesh traffic by default.
    OverseasRendezvous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMetrics {
    pub rtt_ms: u32,
    /// Packet loss in basis points (0..=10000).
    pub loss_bps: u16,
    /// True if this edge represents a direct peer-to-peer link.
    pub direct: bool,
}

impl LinkMetrics {
    pub fn direct(rtt_ms: u32) -> Self {
        Self {
            rtt_ms,
            loss_bps: 0,
            direct: true,
        }
    }

    pub fn relay(rtt_ms: u32, loss_bps: u16) -> Self {
        Self {
            rtt_ms,
            loss_bps,
            direct: false,
        }
    }

    /// Computes latency-weighted SPF cost with a slight relay/hop bias and loss penalty.
    pub fn cost(&self) -> u64 {
        let base = self.rtt_ms as u64;
        let hop_penalty = if self.direct { 1 } else { 5 };
        let loss_penalty = (self.loss_bps as u64) / 25;
        base.saturating_add(hop_penalty)
            .saturating_add(loss_penalty)
    }
}

/// Sliding-window RTT EWMA and packet delivery/loss statistics for a directed link.
#[derive(Debug, Clone)]
pub struct LinkStats {
    alpha: f64,
    rtt_ewma_ms: Option<f64>,
    window_size: usize,
    outcomes: VecDeque<bool>,
    sent: u64,
    received: u64,
    pub direct: bool,
}

impl LinkStats {
    pub const DEFAULT_ALPHA: f64 = 0.25;
    pub const DEFAULT_WINDOW_SIZE: usize = 64;

    pub fn new(direct: bool) -> Self {
        Self::with_params(direct, Self::DEFAULT_ALPHA, Self::DEFAULT_WINDOW_SIZE)
    }

    pub fn with_params(direct: bool, alpha: f64, window_size: usize) -> Self {
        Self {
            alpha: alpha.clamp(0.01, 1.0),
            rtt_ewma_ms: None,
            window_size: window_size.max(1),
            outcomes: VecDeque::new(),
            sent: 0,
            received: 0,
            direct,
        }
    }

    fn push_outcome(&mut self, delivered: bool) {
        if self.outcomes.len() >= self.window_size {
            self.outcomes.pop_front();
        }
        self.outcomes.push_back(delivered);
    }

    pub fn record_sent(&mut self) {
        self.sent = self.sent.saturating_add(1);
    }

    pub fn record_received(&mut self, rtt_ms: Option<u32>) {
        self.received = self.received.saturating_add(1);
        if let Some(rtt) = rtt_ms {
            self.update_rtt(rtt);
        }
        self.push_outcome(true);
    }

    pub fn record_lost(&mut self) {
        self.push_outcome(false);
    }

    pub fn record_rtt(&mut self, rtt_ms: u32) {
        self.update_rtt(rtt_ms);
    }

    fn update_rtt(&mut self, rtt_ms: u32) {
        let sample = rtt_ms as f64;
        self.rtt_ewma_ms = Some(match self.rtt_ewma_ms {
            Some(prev) => self.alpha * sample + (1.0 - self.alpha) * prev,
            None => sample,
        });
    }

    pub fn has_rtt_sample(&self) -> bool {
        self.rtt_ewma_ms.is_some()
    }

    pub fn rtt_ewma_ms(&self) -> u32 {
        self.rtt_ewma_ms
            .map(|v| v.round().max(0.0) as u32)
            .unwrap_or(0)
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn received(&self) -> u64 {
        self.received
    }

    pub fn loss_ratio(&self) -> f64 {
        if !self.outcomes.is_empty() {
            let lost = self.outcomes.iter().filter(|&&ok| !ok).count();
            return (lost as f64) / (self.outcomes.len() as f64);
        }
        if self.sent > 0 {
            let lost = self.sent.saturating_sub(self.received);
            return (lost as f64) / (self.sent as f64);
        }
        0.0
    }

    pub fn loss_bps(&self) -> u16 {
        (self.loss_ratio() * 10_000.0).round().clamp(0.0, 10_000.0) as u16
    }

    pub fn to_metrics(&self) -> LinkMetrics {
        LinkMetrics {
            rtt_ms: self.rtt_ewma_ms(),
            loss_bps: self.loss_bps(),
            direct: self.direct,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkEdge {
    pub from: NodeId,
    pub to: NodeId,
    pub metrics: LinkMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteNextHop {
    pub destination: NodeId,
    pub next_hop: NodeId,
    pub path: Vec<NodeId>,
    pub total_cost: u64,
    pub hops: usize,
    pub via_relay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborLink {
    pub node_id: NodeId,
    pub x25519_pub: [u8; 32],
    pub rtt_ms: u32,
    pub loss_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyLsa {
    pub origin: NodeId,
    pub origin_x25519_pub: [u8; 32],
    pub seq: u64,
    pub ttl: u8,
    pub node_class: NodeClass,
    pub can_relay: bool,
    pub neighbors: Vec<NeighborLink>,
}

#[derive(Clone, Eq, PartialEq)]
struct QueueEntry {
    cost: u64,
    node: NodeId,
}

impl Ord for QueueEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for QueueEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Dijkstra SPF latency-weighted domestic multi-hop routing table.
///
/// Never routes domestic traffic through `NodeClass::OverseasRendezvous` nodes
/// unless explicitly opted in.
pub struct MeshRouter {
    local_node: NodeId,
    classes: HashMap<NodeId, NodeClass>,
    adj: HashMap<NodeId, HashMap<NodeId, LinkMetrics>>,
    link_stats: HashMap<(NodeId, NodeId), LinkStats>,
    revoked: BTreeSet<NodeId>,
    relay_opt_out: BTreeSet<NodeId>,
    allow_overseas_relay: bool,
    dynamic_peer_relay_enabled: bool,
    dynamic_relays: BTreeSet<NodeId>,
}

impl MeshRouter {
    pub fn new(local_node: NodeId) -> Self {
        let mut classes = HashMap::new();
        classes.insert(local_node, NodeClass::DomesticPeer);
        Self {
            local_node,
            classes,
            adj: HashMap::new(),
            link_stats: HashMap::new(),
            revoked: BTreeSet::new(),
            relay_opt_out: BTreeSet::new(),
            allow_overseas_relay: false,
            dynamic_peer_relay_enabled: true,
            dynamic_relays: BTreeSet::new(),
        }
    }

    pub fn local_node(&self) -> NodeId {
        self.local_node
    }

    pub fn set_node_class(&mut self, node: NodeId, class: NodeClass) {
        self.classes.insert(node, class);
    }

    pub fn set_revoked_nodes(&mut self, revoked: BTreeSet<NodeId>) {
        self.revoked = revoked;
    }

    pub fn set_relay_opt_out(&mut self, node: NodeId, opt_out: bool) {
        if opt_out {
            self.relay_opt_out.insert(node);
            self.dynamic_relays.remove(&node);
        } else {
            self.relay_opt_out.remove(&node);
        }
    }

    pub fn is_relay_opt_out(&self, node: &NodeId) -> bool {
        self.relay_opt_out.contains(node)
    }

    pub fn set_allow_overseas_relay(&mut self, allow: bool) {
        self.allow_overseas_relay = allow;
    }

    pub fn set_dynamic_peer_relay(&mut self, enabled: bool) {
        self.dynamic_peer_relay_enabled = enabled;
    }

    pub fn is_dynamic_peer_relay_enabled(&self) -> bool {
        self.dynamic_peer_relay_enabled
    }

    /// Inspects connected `DomesticPeer` neighbors (never `OverseasRendezvous`, never `revoked`)
    /// with healthy `LinkStats` (`rtt_ewma_ms <= max_rtt_ms` and `loss_pct <= max_loss_pct`),
    /// updates `dynamic_relays`, and returns the sorted active list.
    pub fn promote_dynamic_relays(&mut self, max_rtt_ms: u32, max_loss_pct: f32) -> Vec<NodeId> {
        let mut promoted = BTreeSet::new();
        if let Some(neighbors) = self.adj.get(&self.local_node) {
            for &peer in neighbors.keys() {
                if peer == self.local_node
                    || self.revoked.contains(&peer)
                    || self.relay_opt_out.contains(&peer)
                {
                    continue;
                }
                if self.node_class(&peer) != NodeClass::DomesticPeer {
                    continue;
                }
                let stats = self
                    .link_stats
                    .get(&(self.local_node, peer))
                    .or_else(|| self.link_stats.get(&(peer, self.local_node)));
                let Some(stats) = stats else {
                    continue;
                };
                if !stats.has_rtt_sample() {
                    continue;
                }
                let loss_pct = stats.loss_ratio() * 100.0;
                if stats.rtt_ewma_ms() <= max_rtt_ms && loss_pct <= f64::from(max_loss_pct) {
                    promoted.insert(peer);
                }
            }
        }
        self.dynamic_relays = promoted;
        self.active_dynamic_relays()
    }

    pub fn active_dynamic_relays(&self) -> Vec<NodeId> {
        if !self.dynamic_peer_relay_enabled {
            return Vec::new();
        }
        self.dynamic_relays.iter().copied().collect()
    }

    pub fn upsert_link(&mut self, from: NodeId, to: NodeId, metrics: LinkMetrics) {
        if from == to {
            return;
        }
        self.adj.entry(from).or_default().insert(to, metrics);
    }

    pub fn upsert_bidirectional_link(&mut self, a: NodeId, b: NodeId, metrics: LinkMetrics) {
        self.upsert_link(a, b, metrics);
        self.upsert_link(b, a, metrics);
    }

    pub fn remove_link(&mut self, from: &NodeId, to: &NodeId) {
        if let Some(neighbors) = self.adj.get_mut(from) {
            neighbors.remove(to);
        }
        self.link_stats.remove(&(*from, *to));
    }

    /// Replace live `LinkStats` for a directed edge and immediately refresh its SPF cost.
    pub fn update_link_stats(&mut self, from: NodeId, to: NodeId, stats: LinkStats) {
        if from == to {
            return;
        }
        let metrics = stats.to_metrics();
        self.link_stats.insert((from, to), stats);
        self.upsert_link(from, to, metrics);
    }

    /// Record a sent probe/packet on a directed link.
    pub fn record_link_sent(&mut self, from: NodeId, to: NodeId, direct: bool) {
        if from == to {
            return;
        }
        let entry = self
            .link_stats
            .entry((from, to))
            .or_insert_with(|| LinkStats::new(direct));
        entry.direct = direct;
        entry.record_sent();
        let metrics = entry.to_metrics();
        self.upsert_link(from, to, metrics);
    }

    /// Record a received packet (with optional RTT sample) and refresh SPF cost.
    pub fn record_link_received(
        &mut self,
        from: NodeId,
        to: NodeId,
        direct: bool,
        rtt_ms: Option<u32>,
    ) {
        if from == to {
            return;
        }
        let entry = self
            .link_stats
            .entry((from, to))
            .or_insert_with(|| LinkStats::new(direct));
        entry.direct = direct;
        entry.record_received(rtt_ms);
        let metrics = entry.to_metrics();
        self.upsert_link(from, to, metrics);
    }

    /// Record a lost packet/probe on a directed link and refresh SPF cost.
    pub fn record_link_lost(&mut self, from: NodeId, to: NodeId, direct: bool) {
        if from == to {
            return;
        }
        let entry = self
            .link_stats
            .entry((from, to))
            .or_insert_with(|| LinkStats::new(direct));
        entry.direct = direct;
        entry.record_lost();
        let metrics = entry.to_metrics();
        self.upsert_link(from, to, metrics);
    }

    pub fn link_stats(&self, from: &NodeId, to: &NodeId) -> Option<&LinkStats> {
        self.link_stats.get(&(*from, *to))
    }

    fn node_class(&self, node: &NodeId) -> NodeClass {
        self.classes
            .get(node)
            .copied()
            .unwrap_or(NodeClass::DomesticPeer)
    }

    fn can_transit(&self, node: &NodeId) -> bool {
        if self.revoked.contains(node) || self.relay_opt_out.contains(node) {
            return false;
        }
        match self.node_class(node) {
            NodeClass::DomesticRelay => true,
            NodeClass::DomesticPeer => {
                self.dynamic_peer_relay_enabled && self.dynamic_relays.contains(node)
            }
            NodeClass::OverseasRendezvous => self.allow_overseas_relay,
        }
    }

    fn compute_routes_internal(&self, blocked_direct: Option<&NodeId>) -> HashMap<NodeId, RouteNextHop> {
        let mut dist: HashMap<NodeId, u64> = HashMap::new();
        let mut prev: HashMap<NodeId, NodeId> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(self.local_node, 0);
        heap.push(QueueEntry {
            cost: 0,
            node: self.local_node,
        });

        while let Some(QueueEntry { cost, node }) = heap.pop() {
            if let Some(&best) = dist.get(&node) {
                if cost > best {
                    continue;
                }
            }

            // Only the source node and allowed transit relays may forward further.
            if node != self.local_node && !self.can_transit(&node) {
                continue;
            }

            let Some(neighbors) = self.adj.get(&node) else {
                continue;
            };

            for (&next, metrics) in neighbors {
                if self.revoked.contains(&next) {
                    continue;
                }
                if node == self.local_node && blocked_direct == Some(&next) {
                    continue;
                }
                if !self.allow_overseas_relay
                    && self.node_class(&next) == NodeClass::OverseasRendezvous
                {
                    continue;
                }

                let next_cost = cost.saturating_add(metrics.cost());
                let is_better = match dist.get(&next) {
                    Some(&cur) => next_cost < cur,
                    None => true,
                };
                if is_better {
                    dist.insert(next, next_cost);
                    prev.insert(next, node);
                    heap.push(QueueEntry {
                        cost: next_cost,
                        node: next,
                    });
                }
            }
        }

        let mut routes = HashMap::new();
        for (&dst, &total_cost) in &dist {
            if dst == self.local_node {
                continue;
            }
            let mut path = Vec::new();
            let mut cur = dst;
            let mut guard = 0usize;
            while cur != self.local_node {
                path.push(cur);
                guard += 1;
                if guard > dist.len() + 1 {
                    path.clear();
                    break;
                }
                let Some(&p) = prev.get(&cur) else {
                    path.clear();
                    break;
                };
                cur = p;
            }
            if path.is_empty() {
                continue;
            }
            path.push(self.local_node);
            path.reverse();

            let next_hop = path[1];
            let hops = path.len() - 1;
            routes.insert(
                dst,
                RouteNextHop {
                    destination: dst,
                    next_hop,
                    path,
                    total_cost,
                    hops,
                    via_relay: hops > 1,
                },
            );
        }
        routes
    }

    /// Computes shortest latency-weighted domestic paths to all reachable peers.
    pub fn compute_routes(&self) -> HashMap<NodeId, RouteNextHop> {
        self.compute_routes_internal(None)
    }

    pub fn next_hop_for(&self, dst: &NodeId) -> Option<RouteNextHop> {
        self.compute_routes_internal(None).remove(dst)
    }

    /// Selects a domestic path to `dst`. When `direct_failed` is true (e.g. dual hard
    /// symmetric NAT4), excludes the direct edge and picks the lowest-latency domestic
    /// multi-hop relay path without ever traversing overseas rendezvous servers.
    pub fn select_domestic_path(&self, dst: &NodeId, direct_failed: bool) -> Option<RouteNextHop> {
        let blocked = if direct_failed { Some(dst) } else { None };
        self.compute_routes_internal(blocked).remove(dst)
    }
}
