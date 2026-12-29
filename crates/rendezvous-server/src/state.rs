use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, RwLock};

use crate::protocol::{PeerEndpointEntry, ServerMessage};

#[derive(Clone)]
struct EndpointRecord {
    e2ee_blob: String,
    expires_at: Instant,
    network_bucket: Option<String>,
}

#[derive(Clone)]
struct PolicyRecord {
    epoch: u64,
    signed_e2ee_blob: String,
}

/// Blind in-memory state store for the rendezvous server.
/// Stores only opaque E2EE blobs; never sees plaintext IPs, topology, or rules.
#[derive(Clone, Default)]
pub struct RendezvousState {
    inner: Arc<RwLock<InnerState>>,
    mesh_relay_rejected: Arc<AtomicU64>,
}

#[derive(Default)]
struct InnerState {
    endpoints: HashMap<String, EndpointRecord>,
    policies: HashMap<String, PolicyRecord>,
    online_peers: HashMap<String, mpsc::Sender<ServerMessage>>,
}

impl RendezvousState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register_endpoints(
        &self,
        node_id: String,
        e2ee_blob: String,
        ttl_sec: u64,
        network_bucket: Option<String>,
        peer_tx: mpsc::Sender<ServerMessage>,
    ) {
        let clamped_ttl = ttl_sec.clamp(10, 3600);
        let mut g = self.inner.write().await;
        g.endpoints.insert(
            node_id.clone(),
            EndpointRecord {
                e2ee_blob,
                expires_at: Instant::now() + Duration::from_secs(clamped_ttl),
                network_bucket,
            },
        );
        g.online_peers.insert(node_id, peer_tx);
    }

    pub async fn unregister_peer(&self, node_id: &str, peer_tx: &mpsc::Sender<ServerMessage>) {
        let mut g = self.inner.write().await;
        if let Some(existing) = g.online_peers.get(node_id) {
            if existing.same_channel(peer_tx) {
                g.online_peers.remove(node_id);
            }
        }
    }

    pub async fn query_peer(&self, target_node_id: &str) -> Option<String> {
        let mut g = self.inner.write().await;
        if let Some(rec) = g.endpoints.get(target_node_id) {
            if Instant::now() <= rec.expires_at {
                return Some(rec.e2ee_blob.clone());
            }
            g.endpoints.remove(target_node_id);
        }
        None
    }

    /// Returns all non-expired peer endpoint entries registered in `network_bucket`,
    /// excluding `caller_node_id`.
    pub async fn list_network_peers(
        &self,
        network_bucket: &str,
        caller_node_id: &str,
    ) -> Vec<PeerEndpointEntry> {
        let now = Instant::now();
        let mut g = self.inner.write().await;
        g.endpoints.retain(|_, rec| now <= rec.expires_at);
        let mut peers: Vec<PeerEndpointEntry> = g
            .endpoints
            .iter()
            .filter(|(node_id, rec)| {
                node_id.as_str() != caller_node_id
                    && rec.network_bucket.as_deref() == Some(network_bucket)
            })
            .map(|(node_id, rec)| PeerEndpointEntry {
                node_id: node_id.clone(),
                e2ee_endpoints_blob: rec.e2ee_blob.clone(),
            })
            .collect();
        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
    }

    pub async fn deliver_punch_sync(
        &self,
        target_node_id: &str,
        from_node_id: String,
        e2ee_envelope: String,
    ) -> bool {
        let tx_opt = {
            let g = self.inner.read().await;
            g.online_peers.get(target_node_id).cloned()
        };
        if let Some(tx) = tx_opt {
            tx.send(ServerMessage::PunchDeliver {
                from_node_id,
                e2ee_envelope,
            })
            .await
            .is_ok()
        } else {
            false
        }
    }

    /// Store an E2EE policy snapshot if `epoch` is strictly greater than the stored epoch.
    /// Returns `Ok(())` on update or `Err(current_epoch)` if stale.
    pub async fn put_policy_snapshot(
        &self,
        network_id: String,
        epoch: u64,
        signed_e2ee_blob: String,
    ) -> Result<(), u64> {
        let mut g = self.inner.write().await;
        if let Some(existing) = g.policies.get(&network_id) {
            if epoch <= existing.epoch {
                return Err(existing.epoch);
            }
        }
        g.policies.insert(
            network_id,
            PolicyRecord {
                epoch,
                signed_e2ee_blob,
            },
        );
        Ok(())
    }

    pub fn record_mesh_relay_rejected(&self) -> u64 {
        self.mesh_relay_rejected.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn mesh_relay_rejected_count(&self) -> u64 {
        self.mesh_relay_rejected.load(Ordering::Relaxed)
    }

    pub async fn get_policy_snapshot(&self, network_id: &str) -> Option<(u64, String)> {
        let g = self.inner.read().await;
        g.policies
            .get(network_id)
            .map(|r| (r.epoch, r.signed_e2ee_blob.clone()))
    }
}
