use serde::{Deserialize, Serialize};

pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    RegisterEndpoints {
        node_id: String,
        e2ee_endpoints_blob: String,
        ttl_sec: u64,
    },
    QueryPeer {
        target_node_id: String,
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
    },
    GetPolicySnapshot {
        network_id: String,
    },
    MeshRelayRequest {
        target_node_id: String,
        payload: String,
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
    Error {
        message: String,
    },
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
