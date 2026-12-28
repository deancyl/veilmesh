use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

use crate::config::ObfConfig;
use crate::replay::ReplayWindow;
use crate::ObfUdpError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    IpPacket = 0x01,
    Keepalive = 0x02,
    Control = 0x03,
    ReflectProbe = 0x04,
}

impl FrameType {
    fn from_u8(v: u8) -> Result<Self, ObfUdpError> {
        match v {
            0x01 => Ok(Self::IpPacket),
            0x02 => Ok(Self::Keepalive),
            0x03 => Ok(Self::Control),
            0x04 => Ok(Self::ReflectProbe),
            _ => Err(ObfUdpError::MalformedPacket),
        }
    }
}

/// Encrypted bidirectional transport session for domestic ObfUDP.
pub struct TransportSession {
    config: ObfConfig,
    send_key: [u8; 32],
    recv_key: [u8; 32],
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
    pub fn new(config: ObfConfig, send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            config,
            send_key,
            recv_key,
            send_counter: 0,
            replay_window: ReplayWindow::new(),
        }
    }

    pub fn config(&self) -> &ObfConfig {
        &self.config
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

        let mut aad = [0u8; 12];
        aad[0..4].copy_from_slice(&self.config.h3);
        aad[4..12].copy_from_slice(&counter.to_le_bytes());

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

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_frame(&mut self, packet: &[u8]) -> Result<(FrameType, Vec<u8>), ObfUdpError> {
        if packet.len() < 12 + 3 + 16 {
            return Err(ObfUdpError::MalformedPacket);
        }
        if packet[0..4] != self.config.h3 {
            return Err(ObfUdpError::UnexpectedHeader);
        }

        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&packet[4..12]);
        let counter = u64::from_le_bytes(counter_bytes);

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter_bytes);

        let cipher = ChaCha20Poly1305::new((&self.recv_key).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[12..],
                    aad: &packet[0..12],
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
