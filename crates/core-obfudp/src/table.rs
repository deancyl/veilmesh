use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::config::ObfConfig;
use crate::session::{peek_receiver_index as session_peek_receiver_index, FrameType, TransportSession, TRANSPORT_HEADER_LEN};
use crate::ObfUdpError;

/// Default grace period for keeping a previous session key alive after a rekey.
pub const DEFAULT_REKEY_GRACE_WINDOW: Duration = Duration::from_secs(30);

/// Single session slot stored inside `SessionTable`, keyed by local `receiver_index`.
pub struct SessionEntry {
    pub peer_id: [u8; 32],
    pub peer_addr: SocketAddr,
    pub session: TransportSession,
    pub created_at: Instant,
    /// When `Some(deadline)`, this slot is draining after a rekey and will expire at `deadline`.
    pub draining_until: Option<Instant>,
}

impl SessionEntry {
    pub fn is_draining(&self) -> bool {
        self.draining_until.is_some()
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        self.draining_until.is_some_and(|deadline| now >= deadline)
    }
}

/// Output of `SessionTable::decrypt_from_addr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedPacket {
    pub receiver_index: u32,
    pub peer_id: [u8; 32],
    pub peer_addr: SocketAddr,
    pub frame_type: FrameType,
    pub payload: Vec<u8>,
    pub roamed: bool,
    pub from_draining_slot: bool,
}

/// O(1) multi-peer session demultiplexing table with:
/// - `receiver_index` lookup before decryption (`peek_receiver_index`),
/// - authenticated NAT endpoint roaming (updates `peer_addr` only after AEAD + replay pass),
/// - overlapping zero-drop rekey with configurable draining grace window.
pub struct SessionTable {
    config: ObfConfig,
    entries: HashMap<u32, SessionEntry>,
    active_by_peer: HashMap<[u8; 32], u32>,
    grace_window: Duration,
    next_index: u32,
}

impl SessionTable {
    pub fn new(config: ObfConfig) -> Self {
        Self::with_grace_window(config, DEFAULT_REKEY_GRACE_WINDOW)
    }

    pub fn with_grace_window(config: ObfConfig, grace_window: Duration) -> Self {
        Self {
            config,
            entries: HashMap::new(),
            active_by_peer: HashMap::new(),
            grace_window,
            next_index: 1,
        }
    }

    pub fn config(&self) -> &ObfConfig {
        &self.config
    }

    /// Replace the wire obfuscation configuration and clear existing sessions
    /// from the previous network so stale H1/H2/H3 sessions cannot linger after dynamic join.
    pub fn set_config(&mut self, config: ObfConfig) {
        self.config = config;
        self.entries.clear();
        self.active_by_peer.clear();
        self.next_index = 1;
    }

    pub fn grace_window(&self) -> Duration {
        self.grace_window
    }

    pub fn set_grace_window(&mut self, grace_window: Duration) {
        self.grace_window = grace_window;
    }

    /// Allocate a fresh non-zero local `receiver_index` not currently in use.
    pub fn allocate_index(&mut self) -> u32 {
        loop {
            let idx = self.next_index;
            self.next_index = self.next_index.wrapping_add(1);
            if self.next_index == 0 {
                self.next_index = 1;
            }
            if idx != 0 && !self.entries.contains_key(&idx) {
                return idx;
            }
        }
    }

    /// Peek the 4-byte LE `receiver_index` from a v2 transport frame before decryption.
    pub fn peek_receiver_index(&self, packet: &[u8]) -> Option<u32> {
        session_peek_receiver_index(&self.config, packet)
    }

    /// Insert a newly established active session under `session.local_index()`.
    ///
    /// If the peer already had an active session under a different index, the old
    /// slot is moved to draining for `grace_window` so in-flight packets are not dropped.
    pub fn insert_session(
        &mut self,
        peer_id: [u8; 32],
        peer_addr: SocketAddr,
        session: TransportSession,
    ) -> u32 {
        let now = Instant::now();
        let new_index = session.local_index();

        if let Some(old_index) = self.active_by_peer.insert(peer_id, new_index) {
            if old_index != new_index {
                if let Some(old_entry) = self.entries.get_mut(&old_index) {
                    old_entry.draining_until = Some(now + self.grace_window);
                }
            }
        }

        self.entries.insert(
            new_index,
            SessionEntry {
                peer_id,
                peer_addr,
                session,
                created_at: now,
                draining_until: None,
            },
        );
        new_index
    }

    /// Rotate an existing peer's active session to `new_session`, retaining the
    /// previous `receiver_index` as a draining slot for `grace_window`.
    ///
    /// Returns `Some(previous_index)` if a prior active slot was transitioned to draining,
    /// or `None` if `peer_key` had no active session (in which case nothing is inserted unless
    /// an address is supplied via `insert_session` / `rotate_session_with_addr`).
    pub fn rotate_session(
        &mut self,
        peer_key: [u8; 32],
        new_session: TransportSession,
    ) -> Option<u32> {
        let old_index = self.active_by_peer.get(&peer_key).copied()?;
        let inherited_addr = self.entries.get(&old_index)?.peer_addr;
        let old = self.insert_session(peer_key, inherited_addr, new_session);
        let _ = old;
        Some(old_index)
    }

    /// Rotate a peer's active session while explicitly updating the initial endpoint address.
    pub fn rotate_session_with_addr(
        &mut self,
        peer_key: [u8; 32],
        peer_addr: SocketAddr,
        new_session: TransportSession,
    ) -> Option<u32> {
        let old_index = self.active_by_peer.get(&peer_key).copied();
        self.insert_session(peer_key, peer_addr, new_session);
        old_index
    }

    /// Decrypt an incoming transport packet using O(1) `receiver_index` lookup.
    ///
    /// Security invariant: `peer_addr` is updated for NAT roaming **only after**
    /// AEAD authentication and anti-replay verification succeed.
    pub fn decrypt_from_addr(
        &mut self,
        packet: &[u8],
        src_addr: SocketAddr,
    ) -> Result<DecryptedPacket, ObfUdpError> {
        if packet.len() < TRANSPORT_HEADER_LEN {
            return Err(ObfUdpError::MalformedPacket);
        }
        if packet[0..4] != self.config.h3 {
            return Err(ObfUdpError::UnexpectedHeader);
        }
        let receiver_index =
            u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);

        let now = Instant::now();
        let is_expired = self
            .entries
            .get(&receiver_index)
            .is_some_and(|e| e.is_expired(now));
        if is_expired {
            self.entries.remove(&receiver_index);
            return Err(ObfUdpError::UnknownSession(receiver_index));
        }

        let entry = self
            .entries
            .get_mut(&receiver_index)
            .ok_or(ObfUdpError::UnknownSession(receiver_index))?;

        // Decrypt and validate anti-replay BEFORE mutating peer_addr.
        let (frame_type, payload) = entry.session.decrypt_frame(packet)?;

        let from_draining_slot = entry.is_draining();
        let roamed = if !from_draining_slot && entry.peer_addr != src_addr {
            entry.peer_addr = src_addr;
            true
        } else {
            false
        };

        let peer_id = entry.peer_id;
        let peer_addr = entry.peer_addr;

        Ok(DecryptedPacket {
            receiver_index,
            peer_id,
            peer_addr,
            frame_type,
            payload,
            roamed,
            from_draining_slot,
        })
    }

    /// Encrypt an outbound frame for a peer using its active session slot.
    pub fn encrypt_for_peer(
        &mut self,
        peer_id: &[u8; 32],
        frame_type: FrameType,
        payload: &[u8],
    ) -> Result<(SocketAddr, Vec<u8>), ObfUdpError> {
        let idx = self
            .active_by_peer
            .get(peer_id)
            .copied()
            .ok_or(ObfUdpError::PeerNotFound)?;
        let entry = self
            .entries
            .get_mut(&idx)
            .ok_or(ObfUdpError::UnknownSession(idx))?;
        let frame = entry.session.encrypt_frame(frame_type, payload)?;
        Ok((entry.peer_addr, frame))
    }

    /// Return the owning `peer_id` for a local `receiver_index` (active or draining).
    pub fn peer_id(&self, receiver_index: u32) -> Option<[u8; 32]> {
        self.entries.get(&receiver_index).map(|e| e.peer_id)
    }

    /// Return the current authenticated endpoint address for a peer's active session.
    pub fn peer_addr(&self, peer_id: &[u8; 32]) -> Option<SocketAddr> {
        let idx = self.active_by_peer.get(peer_id)?;
        self.entries.get(idx).map(|e| e.peer_addr)
    }

    /// Return the active local `receiver_index` for a peer.
    pub fn active_receiver_index(&self, peer_id: &[u8; 32]) -> Option<u32> {
        self.active_by_peer.get(peer_id).copied()
    }

    /// Number of active (non-draining) peer sessions.
    pub fn active_session_count(&self) -> usize {
        self.active_by_peer.len()
    }

    /// Total number of slots currently retained in memory (active + draining).
    pub fn total_slot_count(&self) -> usize {
        self.entries.len()
    }

    /// Remove all active and draining slots belonging to `peer_id`.
    pub fn remove_peer(&mut self, peer_id: &[u8; 32]) -> usize {
        self.active_by_peer.remove(peer_id);
        let before = self.entries.len();
        self.entries.retain(|_, e| &e.peer_id != peer_id);
        before - self.entries.len()
    }

    /// Evict draining slots whose grace window has elapsed.
    pub fn prune_expired(&mut self) -> usize {
        let now = Instant::now();
        let before = self.entries.len();
        self.entries.retain(|_, e| !e.is_expired(now));
        before - self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{respond_handshake, InitiatorHandshake};
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn set_config_replaces_config_and_clears_stale_sessions() {
        let psk_old = [0x11u8; 32];
        let psk_new = [0x22u8; 32];
        let cfg_old = ObfConfig::derive_from_psk(&psk_old);
        let cfg_new = ObfConfig::derive_from_psk(&psk_new);
        assert_ne!(cfg_old.h3, cfg_new.h3);

        let sk_i = StaticSecret::random_from_rng(OsRng);
        let pk_i = PublicKey::from(&sk_i).to_bytes();
        let sk_r = StaticSecret::random_from_rng(OsRng);
        let pk_r = PublicKey::from(&sk_r).to_bytes();

        let (init, msg1) =
            InitiatorHandshake::initiate(cfg_old.clone(), psk_old, sk_i.to_bytes(), pk_r, 1)
                .unwrap();
        let (msg2, _resp, _) =
            respond_handshake(cfg_old.clone(), psk_old, sk_r.to_bytes(), 2, &msg1).unwrap();
        let init_sess = init.finish(&msg2).unwrap();

        let mut table = SessionTable::new(cfg_old);
        let addr: SocketAddr = "127.0.0.1:45821".parse().unwrap();
        table.insert_session(pk_i, addr, init_sess);
        assert_eq!(table.active_session_count(), 1);
        assert_eq!(table.total_slot_count(), 1);

        table.set_config(cfg_new.clone());
        assert_eq!(table.config(), &cfg_new);
        assert_eq!(table.active_session_count(), 0);
        assert_eq!(table.total_slot_count(), 0);
        assert!(table.active_receiver_index(&pk_i).is_none());
    }
}
