use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

use crate::config::ObfConfig;
use crate::replay::ReplayWindow;
use crate::ObfUdpError;

/// Length of the authenticated transport frame header:
/// `H3 (4B) || receiver_index (4B LE) || counter (8B LE)`.
pub const TRANSPORT_HEADER_LEN: usize = 16;

/// Minimum wire length of a `RelayPacket`: `target_node_id (32B) || ttl (1B)`.
pub const RELAY_HEADER_LEN: usize = 33;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    IpPacket = 0x01,
    Keepalive = 0x02,
    Control = 0x03,
    ReflectProbe = 0x04,
    RelayForward = 0x05,
}

impl FrameType {
    fn from_u8(v: u8) -> Result<Self, ObfUdpError> {
        match v {
            0x01 => Ok(Self::IpPacket),
            0x02 => Ok(Self::Keepalive),
            0x03 => Ok(Self::Control),
            0x04 => Ok(Self::ReflectProbe),
            0x05 => Ok(Self::RelayForward),
            _ => Err(ObfUdpError::MalformedPacket),
        }
    }
}

/// Inner payload codec for `FrameType::RelayForward` (domestic OpenWrt multi-hop relay).
///
/// Wire layout: `target_node_id (32B) || ttl (1B) || payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub target_node_id: [u8; 32],
    pub ttl: u8,
    pub payload: Vec<u8>,
}

impl RelayPacket {
    pub fn new(target_node_id: [u8; 32], ttl: u8, payload: Vec<u8>) -> Self {
        Self {
            target_node_id,
            ttl,
            payload,
        }
    }

    /// Encode the relay packet, enforcing `ttl > 0` and frame payload size limits.
    pub fn encode(&self) -> Result<Vec<u8>, ObfUdpError> {
        if self.ttl == 0 {
            return Err(ObfUdpError::TtlExhausted);
        }
        let total_len = RELAY_HEADER_LEN
            .checked_add(self.payload.len())
            .ok_or(ObfUdpError::PayloadTooLarge)?;
        if total_len > u16::MAX as usize {
            return Err(ObfUdpError::PayloadTooLarge);
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&self.target_node_id);
        out.push(self.ttl);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode a `RelayPacket` payload, rejecting truncated buffers or `ttl == 0`.
    pub fn decode(bytes: &[u8]) -> Result<Self, ObfUdpError> {
        if bytes.len() < RELAY_HEADER_LEN {
            return Err(ObfUdpError::MalformedPacket);
        }
        let mut target_node_id = [0u8; 32];
        target_node_id.copy_from_slice(&bytes[0..32]);
        let ttl = bytes[32];
        if ttl == 0 {
            return Err(ObfUdpError::TtlExhausted);
        }
        Ok(Self {
            target_node_id,
            ttl,
            payload: bytes[33..].to_vec(),
        })
    }

    /// Decrement TTL before forwarding to the next domestic hop.
    ///
    /// Returns `Err(ObfUdpError::TtlExhausted)` if the packet cannot be forwarded further
    /// (i.e., `ttl` was already `0` or decrements to `0`).
    pub fn decrement_ttl(&mut self) -> Result<u8, ObfUdpError> {
        if self.ttl <= 1 {
            self.ttl = 0;
            return Err(ObfUdpError::TtlExhausted);
        }
        self.ttl -= 1;
        Ok(self.ttl)
    }
}

/// Extract the 4-byte LE `receiver_index` from a v3 transport frame without decrypting
/// the AEAD payload (header is XOR-masked with BLAKE3 keyed-hash of `ct[0..16]`).
pub fn peek_receiver_index(config: &ObfConfig, packet: &[u8]) -> Option<u32> {
    let hdr = config.unmask_header(packet)?;
    if !config.matches_h3(&hdr[0..4]) {
        return None;
    }
    Some(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]))
}

/// Encrypted bidirectional transport session for domestic ObfUDP (v3 wire format).
///
/// Transport frame format: `masked_hdr (16B) || AEAD_ct` where:
/// - `plain_hdr = pick_h3() (4B) || receiver_index (4B LE) || counter (8B LE)`
/// - `masked_hdr = plain_hdr ^ BLAKE3_keyed(header_mask_key, ct[0..16])[0..16]`
/// All 16 plaintext header bytes are authenticated as AEAD associated data (AAD).
pub struct TransportSession {
    config: ObfConfig,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    local_index: u32,
    peer_index: u32,
    send_counter: u64,
    replay_window: ReplayWindow,
}

impl Drop for TransportSession {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl TransportSession {
    pub fn new(
        config: ObfConfig,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        local_index: u32,
        peer_index: u32,
    ) -> Self {
        Self {
            config,
            send_key,
            recv_key,
            local_index,
            peer_index,
            send_counter: 0,
            replay_window: ReplayWindow::new(),
        }
    }

    pub fn config(&self) -> &ObfConfig {
        &self.config
    }

    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    pub fn peer_index(&self) -> u32 {
        self.peer_index
    }

    pub fn encrypt_frame(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
    ) -> Result<Vec<u8>, ObfUdpError> {
        if payload.len() > u16::MAX as usize {
            return Err(ObfUdpError::PayloadTooLarge);
        }
        let counter = self.send_counter;
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(ObfUdpError::CounterExhausted)?;

        let pad_len = self.config.random_pad_len();
        let mut pt = Vec::with_capacity(3 + payload.len() + pad_len);
        pt.push(frame_type as u8);
        pt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pt.extend_from_slice(payload);
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            OsRng.fill_bytes(&mut pad);
            pt.extend_from_slice(&pad);
        }

        let mut aad = [0u8; TRANSPORT_HEADER_LEN];
        aad[0..4].copy_from_slice(&self.config.pick_h3());
        aad[4..8].copy_from_slice(&self.peer_index.to_le_bytes());
        aad[8..16].copy_from_slice(&counter.to_le_bytes());

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());

        let cipher = ChaCha20Poly1305::new((&self.send_key).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .map_err(|_| ObfUdpError::CryptoFailure)?;

        let ct_prefix: &[u8; 16] = ct[0..16]
            .try_into()
            .map_err(|_| ObfUdpError::CryptoFailure)?;
        let mask = self.config.header_mask16(ct_prefix);
        let mut masked_hdr = [0u8; TRANSPORT_HEADER_LEN];
        for i in 0..TRANSPORT_HEADER_LEN {
            masked_hdr[i] = aad[i] ^ mask[i];
        }

        let mut out = Vec::with_capacity(TRANSPORT_HEADER_LEN + ct.len());
        out.extend_from_slice(&masked_hdr);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_frame(&mut self, packet: &[u8]) -> Result<(FrameType, Vec<u8>), ObfUdpError> {
        if packet.len() < TRANSPORT_HEADER_LEN + 3 + 16 {
            return Err(ObfUdpError::MalformedPacket);
        }
        let hdr = self
            .config
            .unmask_header(packet)
            .ok_or(ObfUdpError::MalformedPacket)?;
        if !self.config.matches_h3(&hdr[0..4]) {
            return Err(ObfUdpError::UnexpectedHeader);
        }

        let receiver_index = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        if receiver_index != self.local_index {
            return Err(ObfUdpError::UnknownSession(receiver_index));
        }

        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&hdr[8..16]);
        let counter = u64::from_le_bytes(counter_bytes);

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter_bytes);

        let cipher = ChaCha20Poly1305::new((&self.recv_key).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[TRANSPORT_HEADER_LEN..],
                    aad: &hdr,
                },
            )
            .map_err(|_| ObfUdpError::AuthenticationFailed)?;

        if pt.len() < 3 {
            return Err(ObfUdpError::MalformedPacket);
        }
        let frame_type = FrameType::from_u8(pt[0])?;
        let payload_len = u16::from_be_bytes([pt[1], pt[2]]) as usize;
        if pt.len() < 3 + payload_len {
            return Err(ObfUdpError::MalformedPacket);
        }

        // Only advance replay window AFTER authentication & frame validation succeed.
        if !self.replay_window.check_and_mark(counter) {
            return Err(ObfUdpError::ReplayDetected);
        }

        Ok((frame_type, pt[3..3 + payload_len].to_vec()))
    }
}
