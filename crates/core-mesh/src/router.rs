use std::cmp::Ordering;
use std::collections::{BTreeSet, BinaryHeap, HashMap};

use core_identity::NodeId;

/// Classification used to enforce domestic-only multi-hop routing invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    revoked: BTreeSet<NodeId>,
    allow_overseas_relay: bool,
}

impl MeshRouter {
    pub fn new(local_node: NodeId) -> Self {
        let mut classes = HashMap::new();
        classes.insert(local_node, NodeClass::DomesticPeer);
        Self {
            local_node,
            classes,
            adj: HashMap::new(),
            revoked: BTreeSet::new(),
            allow_overseas_relay: false,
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

    pub fn set_allow_overseas_relay(&mut self, allow: bool) {
        self.allow_overseas_relay = allow;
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
    }

    fn node_class(&self, node: &NodeId) -> NodeClass {
        self.classes
            .get(node)
            .copied()
            .unwrap_or(NodeClass::DomesticPeer)
    }

    fn can_transit(&self, node: &NodeId) -> bool {
        if self.revoked.contains(node) {
            return false;
        }
        match self.node_class(node) {
            NodeClass::DomesticRelay => true,
            NodeClass::DomesticPeer => false,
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
