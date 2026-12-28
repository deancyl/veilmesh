use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::auth::{
    build_auth_session_id, derive_session_keys, now_unix_sec, verify_auth_session_id, ReplayCache,
    DEFAULT_TIME_WINDOW_SEC,
};
use crate::padding::PaddingScheme;
use crate::tls_frame::{
    build_chrome_client_hello, build_server_hello, parse_client_hello, parse_server_hello,
    TLS_CONTENT_APPDATA, TLS_LEGACY_VERSION,
};
use crate::StealthTlsError;

const MAX_PEEK_BYTES: usize = 8192;
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const KIND_DATA: u8 = 0x01;
const KIND_PADDING: u8 = 0x02;
const KIND_CLOSE: u8 = 0x03;

#[derive(Debug, Clone)]
pub struct StealthClientConfig {
    pub server_name: String,
    pub server_public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub padding: PaddingScheme,
}

#[derive(Clone)]
pub struct StealthServerConfig {
    pub server_secret_key: [u8; 32],
    pub short_id: [u8; 8],
    pub fallback_addr: SocketAddr,
    pub time_window_sec: u64,
    pub replay_cache: Arc<ReplayCache>,
    pub padding: PaddingScheme,
}

impl StealthServerConfig {
    pub fn new(server_secret_key: [u8; 32], short_id: [u8; 8], fallback_addr: SocketAddr) -> Self {
        Self {
            server_secret_key,
            short_id,
            fallback_addr,
            time_window_sec: DEFAULT_TIME_WINDOW_SEC,
            replay_cache: Arc::new(ReplayCache::new()),
            padding: PaddingScheme::default(),
        }
    }
}

pub enum AcceptOutcome {
    Authenticated(StealthStream),
    FallbackCompleted,
}

/// Encrypted bidirectional framed stream wrapped in TLS 1.3 Application Data records.
pub struct StealthStream {
    tcp: TcpStream,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_seq: u64,
    recv_seq: u64,
    padding: PaddingScheme,
    outbound_index: usize,
}

impl Drop for StealthStream {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl StealthStream {
    fn new(
        tcp: TcpStream,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        padding: PaddingScheme,
    ) -> Self {
        Self {
            tcp,
            send_key,
            recv_key,
            send_seq: 0,
            recv_seq: 0,
            padding,
            outbound_index: 0,
        }
    }

    pub async fn connect(
        mut tcp: TcpStream,
        cfg: &StealthClientConfig,
    ) -> Result<Self, StealthTlsError> {
        let e_c_secret = StaticSecret::random_from_rng(OsRng);
        let e_c_pub = PublicKey::from(&e_c_secret).to_bytes();
        let s_pk = PublicKey::from(cfg.server_public_key);
        let static_shared = e_c_secret.diffie_hellman(&s_pk).to_bytes();

        let mut client_random = [0u8; 32];
        OsRng.fill_bytes(&mut client_random);
        let session_id = build_auth_session_id(
            &static_shared,
            &client_random,
            cfg.short_id,
            now_unix_sec(),
        )?;

        let hello =
            build_chrome_client_hello(&cfg.server_name, &client_random, &session_id, &e_c_pub);
        tcp.write_all(&hello).await?;
        tcp.flush().await?;

        let rec = read_tls_record(&mut tcp).await?;
        let parsed = parse_server_hello(&rec)?;
        if parsed.session_id != session_id {
            return Err(StealthTlsError::AuthenticationFailed);
        }

        let e_s_pk = PublicKey::from(parsed.key_share_x25519);
        let ephem_shared = e_c_secret.diffie_hellman(&e_s_pk).to_bytes();
        let (c2s, s2c) = derive_session_keys(&ephem_shared, &static_shared);

        Ok(Self::new(tcp, c2s, s2c, cfg.padding.clone()))
    }

    /// Server-side accept with bounded peek and transparent fallback splicing on ANY failure.
    pub async fn accept_or_fallback(
        mut tcp: TcpStream,
        cfg: &StealthServerConfig,
    ) -> Result<AcceptOutcome, StealthTlsError> {
        let mut peek = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];

        let read_res = tokio::time::timeout(PEEK_TIMEOUT, async {
            loop {
                if peek.len() >= 5 {
                    if peek[0] != 0x16 || peek[1] != 0x03 {
                        // Not a TLS handshake record; immediately fallback.
                        break;
                    }
                    let needed = 5 + u16::from_be_bytes([peek[3], peek[4]]) as usize;
                    if needed > MAX_PEEK_BYTES || peek.len() >= needed {
                        break;
                    }
                }
                if peek.len() >= MAX_PEEK_BYTES {
                    break;
                }
                match tcp.read(&mut tmp).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let take = n.min(MAX_PEEK_BYTES - peek.len());
                        peek.extend_from_slice(&tmp[..take]);
                    }
                    Err(_) => break,
                }
            }
        })
        .await;

        if read_res.is_err() || peek.is_empty() {
            splice_fallback(tcp, &peek, cfg.fallback_addr).await?;
            return Ok(AcceptOutcome::FallbackCompleted);
        }

        let auth_result = (|| -> Result<([u8; 32], [u8; 32], [u8; 32]), StealthTlsError> {
            let ch = parse_client_hello(&peek)?;
            let static_shared = verify_auth_session_id(
                &cfg.server_secret_key,
                &ch.key_share_x25519,
                &ch.client_random,
                &ch.session_id,
                cfg.short_id,
                cfg.time_window_sec,
                &cfg.replay_cache,
            )?;
            Ok((ch.session_id, ch.key_share_x25519, static_shared))
        })();

        let (session_id, c_ephem_pub, static_shared) = match auth_result {
            Ok(vals) => vals,
            Err(_) => {
                splice_fallback(tcp, &peek, cfg.fallback_addr).await?;
                return Ok(AcceptOutcome::FallbackCompleted);
            }
        };

        let e_s_secret = StaticSecret::random_from_rng(OsRng);
        let e_s_pub = PublicKey::from(&e_s_secret).to_bytes();
        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random);
        let sh = build_server_hello(&server_random, &session_id, &e_s_pub);
        tcp.write_all(&sh).await?;
        tcp.flush().await?;

        let c_ephem_pk = PublicKey::from(c_ephem_pub);
        let ephem_shared = e_s_secret.diffie_hellman(&c_ephem_pk).to_bytes();
        let (c2s, s2c) = derive_session_keys(&ephem_shared, &static_shared);

        Ok(AcceptOutcome::Authenticated(Self::new(
            tcp,
            s2c,
            c2s,
            cfg.padding.clone(),
        )))
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<(), StealthTlsError> {
        let idx = self.outbound_index;
        self.outbound_index = self.outbound_index.saturating_add(1);

        let chunks = self.padding.split_payload(data, idx);
        for chunk in chunks {
            self.write_inner_frame(KIND_DATA, chunk, 0).await?;
        }

        let pad_len = self.padding.pad_len(idx);
        if pad_len > 0 {
            self.write_inner_frame(KIND_PADDING, &[], pad_len).await?;
        }
        self.tcp.flush().await?;
        Ok(())
    }

    pub async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, StealthTlsError> {
        loop {
            let rec = match read_tls_record(&mut self.tcp).await {
                Ok(r) => r,
                Err(StealthTlsError::Io(e))
                    if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            if rec[0] != TLS_CONTENT_APPDATA {
                return Err(StealthTlsError::InvalidTlsRecord);
            }
            let seq = self.recv_seq;
            self.recv_seq = self
                .recv_seq
                .checked_add(1)
                .ok_or(StealthTlsError::CryptoFailure)?;

            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&seq.to_le_bytes());

            let cipher = ChaCha20Poly1305::new((&self.recv_key).into());
            let pt = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &rec[5..],
                        aad: &rec[0..5],
                    },
                )
                .map_err(|_| StealthTlsError::AuthenticationFailed)?;

            if pt.len() < 3 {
                return Err(StealthTlsError::InvalidTlsRecord);
            }
            let kind = pt[0];
            let dlen = u16::from_be_bytes([pt[1], pt[2]]) as usize;
            if pt.len() < 3 + dlen {
                return Err(StealthTlsError::InvalidTlsRecord);
            }

            match kind {
                KIND_DATA => return Ok(Some(pt[3..3 + dlen].to_vec())),
                KIND_PADDING => continue,
                KIND_CLOSE => return Ok(None),
                _ => return Err(StealthTlsError::InvalidTlsRecord),
            }
        }
    }

    pub async fn send_close(&mut self) -> Result<(), StealthTlsError> {
        let _ = self.write_inner_frame(KIND_CLOSE, &[], 0).await;
        let _ = self.tcp.flush().await;
        let _ = self.tcp.shutdown().await;
        Ok(())
    }

    async fn write_inner_frame(
        &mut self,
        kind: u8,
        data: &[u8],
        pad_len: usize,
    ) -> Result<(), StealthTlsError> {
        if data.len() > u16::MAX as usize || 3 + data.len() + pad_len + 16 > u16::MAX as usize {
            return Err(StealthTlsError::FrameTooLarge);
        }
        let seq = self.send_seq;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or(StealthTlsError::CryptoFailure)?;

        let mut pt = Vec::with_capacity(3 + data.len() + pad_len);
        pt.push(kind);
        pt.extend_from_slice(&(data.len() as u16).to_be_bytes());
        pt.extend_from_slice(data);
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            OsRng.fill_bytes(&mut pad);
            pt.extend_from_slice(&pad);
        }

        let rec_len = pt.len() + 16;
        let mut header = [0u8; 5];
        header[0] = TLS_CONTENT_APPDATA;
        header[1..3].copy_from_slice(&TLS_LEGACY_VERSION);
        header[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());

        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&seq.to_le_bytes());

        let cipher = ChaCha20Poly1305::new((&self.send_key).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &pt,
                    aad: &header,
                },
            )
            .map_err(|_| StealthTlsError::CryptoFailure)?;

        let mut rec = Vec::with_capacity(5 + ct.len());
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        self.tcp.write_all(&rec).await?;
        Ok(())
    }
}

async fn read_tls_record(tcp: &mut TcpStream) -> Result<Vec<u8>, StealthTlsError> {
    let mut header = [0u8; 5];
    tcp.read_exact(&mut header).await?;
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if body_len > u16::MAX as usize {
        return Err(StealthTlsError::FrameTooLarge);
    }
    let mut rec = Vec::with_capacity(5 + body_len);
    rec.extend_from_slice(&header);
    rec.resize(5 + body_len, 0);
    tcp.read_exact(&mut rec[5..]).await?;
    Ok(rec)
}

async fn splice_fallback(
    mut client: TcpStream,
    peek: &[u8],
    fallback_addr: SocketAddr,
) -> Result<(), StealthTlsError> {
    let mut upstream = TcpStream::connect(fallback_addr).await?;
    if !peek.is_empty() {
        upstream.write_all(peek).await?;
        upstream.flush().await?;
    }
    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
