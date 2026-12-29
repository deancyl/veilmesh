use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::StealthTlsError;

const AUTH_INFO: &[u8] = b"veilmesh-stealthtls-auth-v1";
const SESSION_INFO: &[u8] = b"veilmesh-stealthtls-session-v1";
const SESSION_HYBRID_INFO: &[u8] = b"veilmesh-stealthtls-session-hybrid-v1";
const REPLAY_PRUNE_INTERVAL_SEC: u64 = 60;
const REPLAY_PRUNE_THRESHOLD: usize = 512;
pub const DEFAULT_TIME_WINDOW_SEC: u64 = 60;

pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn derive_key32(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("HKDF-SHA256 expand 32 bytes cannot fail");
    out
}

pub fn derive_session_keys(
    ephem_shared: &[u8; 32],
    static_shared: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(ephem_shared);
    ikm[32..64].copy_from_slice(static_shared);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 64];
    hk.expand(SESSION_INFO, &mut okm)
        .expect("HKDF-SHA256 expand 64 bytes cannot fail");
    ikm.zeroize();
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    okm.zeroize();
    (c2s, s2c)
}

/// Derive directional session keys, optionally mixing a post-quantum shared secret
/// (e.g. FIPS 203 ML-KEM-768) into the HKDF IKM.
///
/// When `pq_shared` is `None`, the output is identical to [`derive_session_keys`].
pub fn derive_session_keys_hybrid(
    ephem_shared: &[u8; 32],
    static_shared: &[u8; 32],
    pq_shared: Option<&[u8]>,
) -> ([u8; 32], [u8; 32]) {
    let Some(pq) = pq_shared else {
        return derive_session_keys(ephem_shared, static_shared);
    };
    let mut ikm = Vec::with_capacity(64 + pq.len());
    ikm.extend_from_slice(ephem_shared);
    ikm.extend_from_slice(static_shared);
    ikm.extend_from_slice(pq);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut okm = [0u8; 64];
    hk.expand(SESSION_HYBRID_INFO, &mut okm)
        .expect("HKDF-SHA256 expand 64 bytes cannot fail");
    ikm.zeroize();
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    okm.zeroize();
    (c2s, s2c)
}

/// Build the 32-byte REALITY-style authenticated `SessionID`:
/// `AEAD(HKDF(X25519(e_c, s_server)), nonce=client_random[0..12], aad=short_id, ts||short_id)`.
pub fn build_auth_session_id(
    client_ephem_shared: &[u8; 32],
    client_random: &[u8; 32],
    short_id: [u8; 8],
    timestamp_sec: u64,
) -> Result<[u8; 32], StealthTlsError> {
    let mut auth_key = derive_key32(client_ephem_shared, AUTH_INFO);
    let cipher = ChaCha20Poly1305::new((&auth_key).into());
    auth_key.zeroize();

    let mut plaintext = [0u8; 16];
    plaintext[0..8].copy_from_slice(&timestamp_sec.to_be_bytes());
    plaintext[8..16].copy_from_slice(&short_id);

    let ct = cipher
        .encrypt(
            Nonce::from_slice(&client_random[0..12]),
            Payload {
                msg: &plaintext,
                aad: &short_id,
            },
        )
        .map_err(|_| StealthTlsError::CryptoFailure)?;

    let out: [u8; 32] = ct
        .try_into()
        .map_err(|_| StealthTlsError::CryptoFailure)?;
    Ok(out)
}

/// Verify a `SessionID` auth token and check the timestamp window.
/// Returns the static DH shared secret on success.
pub fn verify_auth_session_id(
    server_static_secret: &[u8; 32],
    client_ephem_pub: &[u8; 32],
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    expected_short_id: [u8; 8],
    time_window_sec: u64,
    replay_cache: &ReplayCache,
) -> Result<[u8; 32], StealthTlsError> {
    let s_sk = StaticSecret::from(*server_static_secret);
    let c_pk = PublicKey::from(*client_ephem_pub);
    let static_shared = s_sk.diffie_hellman(&c_pk).to_bytes();

    let mut auth_key = derive_key32(&static_shared, AUTH_INFO);
    let cipher = ChaCha20Poly1305::new((&auth_key).into());
    auth_key.zeroize();

    let pt = cipher
        .decrypt(
            Nonce::from_slice(&client_random[0..12]),
            Payload {
                msg: session_id,
                aad: &expected_short_id,
            },
        )
        .map_err(|_| StealthTlsError::AuthenticationFailed)?;

    if pt.len() != 16 {
        return Err(StealthTlsError::AuthenticationFailed);
    }

    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&pt[0..8]);
    let ts = u64::from_be_bytes(ts_bytes);
    let mut got_short_id = [0u8; 8];
    got_short_id.copy_from_slice(&pt[8..16]);

    if got_short_id != expected_short_id {
        return Err(StealthTlsError::AuthenticationFailed);
    }

    let now = now_unix_sec();
    if now.abs_diff(ts) > time_window_sec {
        return Err(StealthTlsError::AuthenticationFailed);
    }

    if !replay_cache.check_and_insert(*session_id, now, time_window_sec * 2 + 10) {
        return Err(StealthTlsError::ReplayDetected);
    }

    Ok(static_shared)
}

#[derive(Default)]
struct ReplayCacheState {
    entries: HashMap<[u8; 32], u64>,
    last_prune_sec: u64,
}

/// Bounded in-memory replay cache for authenticated `SessionID` tokens.
#[derive(Default)]
pub struct ReplayCache {
    inner: Mutex<ReplayCacheState>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `token` has not been seen yet and records it.
    pub fn check_and_insert(&self, token: [u8; 32], now_sec: u64, ttl_sec: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let need_prune = guard.entries.len() > REPLAY_PRUNE_THRESHOLD
            || now_sec.saturating_sub(guard.last_prune_sec) > REPLAY_PRUNE_INTERVAL_SEC;
        if need_prune {
            guard
                .entries
                .retain(|_, seen_at| now_sec.saturating_sub(*seen_at) <= ttl_sec);
            guard.last_prune_sec = now_sec;
        }
        if let Some(&seen_at) = guard.entries.get(&token) {
            if now_sec.saturating_sub(seen_at) <= ttl_sec {
                return false;
            }
        }
        guard.entries.insert(token, now_sec);
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).entries.len()
    }
}
