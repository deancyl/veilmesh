use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::config::ObfConfig;
use crate::session::TransportSession;
use crate::ObfUdpError;

const MSG1_INFO: &[u8] = b"veilmesh-obfudp-msg1-v2";
const MSG2_INFO: &[u8] = b"veilmesh-obfudp-msg2-v2";
const TRANSPORT_INFO: &[u8] = b"veilmesh-obfudp-transport-v2";
const CONFIRM_MAGIC: [u8; 8] = *b"VMOKv200";
const MAX_CLOCK_SKEW_SEC: u64 = 120;

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn derive_kdf(ikm: &[u8], info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = [0u8; 64];
    hk.expand(info, &mut okm)
        .expect("HKDF-SHA256 expand 64 bytes cannot fail");
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    k1.copy_from_slice(&okm[0..32]);
    k2.copy_from_slice(&okm[32..64]);
    okm.zeroize();
    (k1, k2)
}

/// Noise-IK-style initiator handshake state (v2 wire format).
///
/// Exchanges 4-byte `sender_index: u32` (LE) inside the encrypted payloads of
/// Msg1 and Msg2 so both peers learn each other's session index for O(1) demux.
pub struct InitiatorHandshake {
    config: ObfConfig,
    psk: [u8; 32],
    e_i_secret: StaticSecret,
    e_i_pub: [u8; 32],
    s_i_secret: [u8; 32],
    s_r_pub: [u8; 32],
    chaining_key: [u8; 32],
    sender_index: u32,
}

impl InitiatorHandshake {
    /// Produce handshake initiation message:
    /// `H1 (4B) || e_i_pub (32B) || AEAD(s_i_pub (32B) || ts (8B BE) || sender_index (4B LE) || pad)`.
    pub fn initiate(
        config: ObfConfig,
        psk: [u8; 32],
        s_i_secret: [u8; 32],
        s_r_pub: [u8; 32],
        sender_index: u32,
    ) -> Result<(Self, Vec<u8>), ObfUdpError> {
        let e_i_secret = StaticSecret::random_from_rng(OsRng);
        let e_i_pub = PublicKey::from(&e_i_secret).to_bytes();
        let s_i_sk = StaticSecret::from(s_i_secret);
        let s_i_pub = PublicKey::from(&s_i_sk).to_bytes();
        let s_r_pk = PublicKey::from(s_r_pub);

        let dh1 = e_i_secret.diffie_hellman(&s_r_pk);

        let mut ikm = Vec::with_capacity(64);
        ikm.extend_from_slice(&psk);
        ikm.extend_from_slice(dh1.as_bytes());
        let (k_msg1, chaining_key) = derive_kdf(&ikm, MSG1_INFO);
        ikm.zeroize();

        let pad_len = config.random_pad_len();
        let mut plaintext = Vec::with_capacity(44 + pad_len);
        plaintext.extend_from_slice(&s_i_pub);
        plaintext.extend_from_slice(&now_sec().to_be_bytes());
        plaintext.extend_from_slice(&sender_index.to_le_bytes());
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            OsRng.fill_bytes(&mut pad);
            plaintext.extend_from_slice(&pad);
        }

        let mut aad = [0u8; 36];
        aad[0..4].copy_from_slice(&config.h1);
        aad[4..36].copy_from_slice(&e_i_pub);

        let cipher = ChaCha20Poly1305::new((&k_msg1).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ObfUdpError::CryptoFailure)?;

        let mut msg = Vec::with_capacity(36 + ct.len());
        msg.extend_from_slice(&aad);
        msg.extend_from_slice(&ct);

        let state = Self {
            config,
            psk,
            e_i_secret,
            e_i_pub,
            s_i_secret,
            s_r_pub,
            chaining_key,
            sender_index,
        };
        Ok((state, msg))
    }

    pub fn sender_index(&self) -> u32 {
        self.sender_index
    }

    /// Consume responder's `msg2` and establish an encrypted v2 `TransportSession`.
    ///
    /// Expects `H2 (4B) || e_r_pub (32B) || AEAD(CONFIRM_MAGIC (8B) || responder_index (4B LE) || pad)`.
    pub fn finish(self, msg2: &[u8]) -> Result<TransportSession, ObfUdpError> {
        if msg2.len() < 36 + 12 + 16 {
            return Err(ObfUdpError::MalformedPacket);
        }
        if msg2[0..4] != self.config.h2 {
            return Err(ObfUdpError::UnexpectedHeader);
        }
        let mut e_r_pub = [0u8; 32];
        e_r_pub.copy_from_slice(&msg2[4..36]);
        let e_r_pk = PublicKey::from(e_r_pub);

        let s_i_sk = StaticSecret::from(self.s_i_secret);
        let s_r_pk = PublicKey::from(self.s_r_pub);
        let dh2 = s_i_sk.diffie_hellman(&s_r_pk);
        let dh3 = self.e_i_secret.diffie_hellman(&e_r_pk);
        let dh4 = s_i_sk.diffie_hellman(&e_r_pk);

        let mut ikm = Vec::with_capacity(160);
        ikm.extend_from_slice(&self.psk);
        ikm.extend_from_slice(&self.chaining_key);
        ikm.extend_from_slice(dh2.as_bytes());
        ikm.extend_from_slice(dh3.as_bytes());
        ikm.extend_from_slice(dh4.as_bytes());
        let (k_msg2, final_ck) = derive_kdf(&ikm, MSG2_INFO);
        ikm.zeroize();

        let cipher = ChaCha20Poly1305::new((&k_msg2).into());
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &msg2[36..],
                    aad: &msg2[0..36],
                },
            )
            .map_err(|_| ObfUdpError::AuthenticationFailed)?;

        if pt.len() < 12 || pt[0..8] != CONFIRM_MAGIC {
            return Err(ObfUdpError::AuthenticationFailed);
        }
        let peer_index = u32::from_le_bytes([pt[8], pt[9], pt[10], pt[11]]);

        let (k_i2r, k_r2i) = derive_kdf(&final_ck, TRANSPORT_INFO);
        let _ = self.e_i_pub;
        Ok(TransportSession::new(
            self.config,
            k_i2r,
            k_r2i,
            self.sender_index,
            peer_index,
        ))
    }
}

/// Process an incoming v2 `msg1` on the responder side, returning
/// `(response_msg2, session, initiator_static_pub)`.
pub fn respond_handshake(
    config: ObfConfig,
    psk: [u8; 32],
    s_r_secret: [u8; 32],
    sender_index: u32,
    msg1: &[u8],
) -> Result<(Vec<u8>, TransportSession, [u8; 32]), ObfUdpError> {
    if msg1.len() < 36 + 44 + 16 {
        return Err(ObfUdpError::MalformedPacket);
    }
    if msg1[0..4] != config.h1 {
        return Err(ObfUdpError::UnexpectedHeader);
    }

    let mut e_i_pub = [0u8; 32];
    e_i_pub.copy_from_slice(&msg1[4..36]);
    let e_i_pk = PublicKey::from(e_i_pub);
    let s_r_sk = StaticSecret::from(s_r_secret);

    let dh1 = s_r_sk.diffie_hellman(&e_i_pk);
    let mut ikm1 = Vec::with_capacity(64);
    ikm1.extend_from_slice(&psk);
    ikm1.extend_from_slice(dh1.as_bytes());
    let (k_msg1, chaining_key) = derive_kdf(&ikm1, MSG1_INFO);
    ikm1.zeroize();

    let cipher1 = ChaCha20Poly1305::new((&k_msg1).into());
    let pt1 = cipher1
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &msg1[36..],
                aad: &msg1[0..36],
            },
        )
        .map_err(|_| ObfUdpError::AuthenticationFailed)?;

    if pt1.len() < 44 {
        return Err(ObfUdpError::MalformedPacket);
    }

    let mut s_i_pub = [0u8; 32];
    s_i_pub.copy_from_slice(&pt1[0..32]);
    let s_i_pk = PublicKey::from(s_i_pub);

    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&pt1[32..40]);
    let ts = u64::from_be_bytes(ts_bytes);
    let now = now_sec();
    if now.abs_diff(ts) > MAX_CLOCK_SKEW_SEC {
        return Err(ObfUdpError::ExpiredTimestamp);
    }

    let peer_index = u32::from_le_bytes([pt1[40], pt1[41], pt1[42], pt1[43]]);

    let e_r_secret = StaticSecret::random_from_rng(OsRng);
    let e_r_pub = PublicKey::from(&e_r_secret).to_bytes();

    let dh2 = s_r_sk.diffie_hellman(&s_i_pk);
    let dh3 = e_r_secret.diffie_hellman(&e_i_pk);
    let dh4 = e_r_secret.diffie_hellman(&s_i_pk);

    let mut ikm2 = Vec::with_capacity(160);
    ikm2.extend_from_slice(&psk);
    ikm2.extend_from_slice(&chaining_key);
    ikm2.extend_from_slice(dh2.as_bytes());
    ikm2.extend_from_slice(dh3.as_bytes());
    ikm2.extend_from_slice(dh4.as_bytes());
    let (k_msg2, final_ck) = derive_kdf(&ikm2, MSG2_INFO);
    ikm2.zeroize();

    let pad_len = config.random_pad_len();
    let mut pt2 = Vec::with_capacity(12 + pad_len);
    pt2.extend_from_slice(&CONFIRM_MAGIC);
    pt2.extend_from_slice(&sender_index.to_le_bytes());
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        OsRng.fill_bytes(&mut pad);
        pt2.extend_from_slice(&pad);
    }

    let mut aad2 = [0u8; 36];
    aad2[0..4].copy_from_slice(&config.h2);
    aad2[4..36].copy_from_slice(&e_r_pub);

    let cipher2 = ChaCha20Poly1305::new((&k_msg2).into());
    let ct2 = cipher2
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &pt2,
                aad: &aad2,
            },
        )
        .map_err(|_| ObfUdpError::CryptoFailure)?;

    let mut msg2 = Vec::with_capacity(36 + ct2.len());
    msg2.extend_from_slice(&aad2);
    msg2.extend_from_slice(&ct2);

    let (k_i2r, k_r2i) = derive_kdf(&final_ck, TRANSPORT_INFO);
    // Responder sends on k_r2i and receives on k_i2r.
    let session = TransportSession::new(config, k_r2i, k_i2r, sender_index, peer_index);
    Ok((msg2, session, s_i_pub))
}
