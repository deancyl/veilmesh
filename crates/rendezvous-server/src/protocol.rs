use core_identity::{verify_ed25519, NetworkId, NodeId, SignedPolicyDocument};
use serde::{Deserialize, Serialize};

pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
pub const MAX_SPLIT_OUTBOUND_RESPONSE_BYTES: usize = 64 * 1024;
pub const MAX_SPLIT_STREAMS_PER_CONN: usize = 32;
pub const MAX_SPLIT_STREAM_CHUNK_BYTES: usize = 16 * 1024;
pub const RDV_REG_DOMAIN: &[u8] = b"veilmesh-rdv-reg-v1";
pub const RDV_POL_DOMAIN: &[u8] = b"veilmesh-rdv-pol-v1";
pub const MAX_REG_CLOCK_SKEW_SEC: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitOutboundPayload {
    pub host: String,
    pub port: u16,
    pub request_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpointEntry {
    pub node_id: String,
    pub e2ee_endpoints_blob: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    RegisterEndpoints {
        node_id: String,
        e2ee_endpoints_blob: String,
        ttl_sec: u64,
        timestamp_sec: u64,
        signature_hex: String,
        #[serde(default)]
        network_bucket: Option<String>,
    },
    QueryPeer {
        target_node_id: String,
    },
    ListNetworkPeers {
        network_bucket: String,
    },
    PunchSync {
        from_node_id: String,
        target_node_id: String,
        e2ee_envelope: String,
    },
    PutPolicySnapshot {
        network_id: String,
        epoch: u64,
        signed_e2ee_blob: String,
        root_pubkey_hex: String,
        signature_hex: String,
    },
    GetPolicySnapshot {
        network_id: String,
    },
    MeshRelayRequest {
        target_node_id: String,
        payload: String,
    },
    SplitOutboundRequest {
        request_id: String,
        e2ee_envelope: String,
    },
    SplitStreamOpen {
        stream_id: u32,
        host: String,
        port: u16,
    },
    SplitStreamData {
        stream_id: u32,
        data_hex: String,
    },
    SplitStreamClose {
        stream_id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Ack,
    PeerEndpoints {
        node_id: String,
        e2ee_endpoints_blob: String,
    },
    NetworkPeers {
        peers: Vec<PeerEndpointEntry>,
    },
    PunchDeliver {
        from_node_id: String,
        e2ee_envelope: String,
    },
    PolicySnapshot {
        network_id: String,
        epoch: u64,
        signed_e2ee_blob: String,
    },
    NotFound,
    StaleEpoch {
        current_epoch: u64,
    },
    RelayDisabled,
    SplitOutboundDisabled,
    SplitOutboundResponse {
        request_id: String,
        response_hex: String,
        truncated: bool,
    },
    SplitStreamOpened {
        stream_id: u32,
    },
    SplitStreamData {
        stream_id: u32,
        data_hex: String,
    },
    SplitStreamClosed {
        stream_id: u32,
        reason: Option<String>,
    },
    Error {
        message: String,
    },
}

/// Computes `BLAKE3("veilmesh-rdv-reg-v1" || node_id || ts || e2ee_endpoints_blob)`.
pub fn registration_digest(
    node_id: &NodeId,
    timestamp_sec: u64,
    e2ee_endpoints_blob: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RDV_REG_DOMAIN);
    hasher.update(node_id.as_bytes());
    hasher.update(&timestamp_sec.to_be_bytes());
    hasher.update(e2ee_endpoints_blob.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Computes registration digest optionally binding an opaque 64-hex `network_bucket`.
/// Returns `registration_digest(...)` unchanged when `network_bucket` is `None`.
pub fn registration_digest_with_bucket(
    node_id: &NodeId,
    timestamp_sec: u64,
    e2ee_endpoints_blob: &str,
    network_bucket: Option<&str>,
) -> [u8; 32] {
    let Some(bucket) = network_bucket else {
        return registration_digest(node_id, timestamp_sec, e2ee_endpoints_blob);
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(RDV_REG_DOMAIN);
    hasher.update(node_id.as_bytes());
    hasher.update(&timestamp_sec.to_be_bytes());
    hasher.update(e2ee_endpoints_blob.as_bytes());
    hasher.update(bucket.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn validate_network_bucket(bucket: &str) -> Result<(), String> {
    if bucket.len() == 64 && bucket.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("network_bucket must be a 64-char hex string".into())
    }
}

/// Computes `BLAKE3("veilmesh-rdv-pol-v1" || network_id || epoch || blake3(signed_e2ee_blob))`.
pub fn policy_put_digest(network_id: &NetworkId, epoch: u64, signed_e2ee_blob: &str) -> [u8; 32] {
    let blob_hash = blake3::hash(signed_e2ee_blob.as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(RDV_POL_DOMAIN);
    hasher.update(network_id.as_bytes());
    hasher.update(&epoch.to_be_bytes());
    hasher.update(blob_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn decode_sig64_hex(s: &str) -> Result<[u8; 64], String> {
    let bytes = hex::decode(s).map_err(|_| "invalid signature hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes (128 hex chars)".to_string())
}

pub fn decode_key32_hex(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s).map_err(|_| "invalid pubkey hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes (64 hex chars)".to_string())
}

pub fn current_unix_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Verifies an authenticated `RegisterEndpoints` request while keeping the server
/// completely blind to the endpoint plaintext.
pub fn verify_registration(
    node_id_hex: &str,
    e2ee_endpoints_blob: &str,
    timestamp_sec: u64,
    signature_hex: &str,
    now_sec: u64,
) -> Result<(), String> {
    verify_registration_with_bucket(
        node_id_hex,
        e2ee_endpoints_blob,
        timestamp_sec,
        signature_hex,
        None,
        now_sec,
    )
}

/// Verifies an authenticated `RegisterEndpoints` request with optional opaque `network_bucket`.
pub fn verify_registration_with_bucket(
    node_id_hex: &str,
    e2ee_endpoints_blob: &str,
    timestamp_sec: u64,
    signature_hex: &str,
    network_bucket: Option<&str>,
    now_sec: u64,
) -> Result<(), String> {
    let skew = now_sec.abs_diff(timestamp_sec);
    if skew > MAX_REG_CLOCK_SKEW_SEC {
        return Err(format!(
            "registration timestamp outside ±{MAX_REG_CLOCK_SKEW_SEC}s window (skew={skew}s)"
        ));
    }
    if let Some(bucket) = network_bucket {
        validate_network_bucket(bucket)?;
    }
    let node_id = NodeId::from_hex(node_id_hex).map_err(|e| format!("invalid node_id: {e}"))?;
    let sig = decode_sig64_hex(signature_hex)?;
    let digest = registration_digest_with_bucket(
        &node_id,
        timestamp_sec,
        e2ee_endpoints_blob,
        network_bucket,
    );
    verify_ed25519(node_id.as_bytes(), &digest, &sig)
        .map_err(|_| "invalid registration signature".to_string())
}

/// Verifies an authenticated `PutPolicySnapshot` request by checking
/// `NetworkId::from_root_public_key(&root_pubkey) == network_id` and either:
/// 1. the Ed25519 signature over `policy_put_digest` (`veilmesh-rdv-pol-v1`, E2EE mailbox mode), or
/// 2. a valid `core_identity::SignedPolicyDocument` JSON (`veilmesh-policy-v1` domain) matching
///    `network_id`, `epoch`, and `signature_hex`.
pub fn verify_policy_put(
    network_id_hex: &str,
    epoch: u64,
    signed_e2ee_blob: &str,
    root_pubkey_hex: &str,
    signature_hex: &str,
) -> Result<(), String> {
    let network_id =
        NetworkId::from_hex(network_id_hex).map_err(|e| format!("invalid network_id: {e}"))?;
    let root_pubkey = decode_key32_hex(root_pubkey_hex)?;
    if NetworkId::from_root_public_key(&root_pubkey) != network_id {
        return Err("root_pubkey does not match network_id".to_string());
    }
    let sig = decode_sig64_hex(signature_hex)?;
    let digest = policy_put_digest(&network_id, epoch, signed_e2ee_blob);
    if verify_ed25519(&root_pubkey, &digest, &sig).is_ok() {
        return Ok(());
    }

    if let Ok(doc) = serde_json::from_str::<SignedPolicyDocument>(signed_e2ee_blob) {
        if doc.document.network_id != network_id {
            return Err("policy document network_id mismatch".to_string());
        }
        if doc.document.epoch != epoch {
            return Err("policy document epoch mismatch".to_string());
        }
        if doc.signature != sig {
            return Err("policy signature does not match document signature".to_string());
        }
        let doc_digest = doc
            .document
            .signing_digest()
            .map_err(|e| format!("invalid policy document digest: {e}"))?;
        if verify_ed25519(&root_pubkey, &doc_digest, &doc.signature).is_ok() {
            return Ok(());
        }
    }

    Err("invalid policy signature".to_string())
}

pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, serde_json::Error> {
    let body = serde_json::to_vec(msg)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(buf: &[u8]) -> Result<T, String> {
    if buf.len() < 4 {
        return Err("frame too short".into());
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_ENVELOPE_BYTES || buf.len() < 4 + len {
        return Err("invalid frame length".into());
    }
    serde_json::from_slice(&buf[4..4 + len]).map_err(|e| e.to_string())
}

/// Incremental reassembler for length-prefixed frames delivered across fragmented
/// AnyTLS-padded `StealthStream::recv_data()` chunks.
#[derive(Default)]
pub struct FrameBuffer {
    buf: Vec<u8>,
}

impl FrameBuffer {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    pub fn try_pop<T: for<'de> Deserialize<'de>>(&mut self) -> Result<Option<T>, String> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len > MAX_ENVELOPE_BYTES {
            self.buf.clear();
            return Err("frame exceeds max envelope size".into());
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let msg = serde_json::from_slice(&self.buf[4..4 + len]).map_err(|e| e.to_string())?;
        self.buf.drain(..4 + len);
        Ok(Some(msg))
    }
}
