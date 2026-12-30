use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::auth::{
    build_auth_session_id, derive_session_keys_hybrid, now_unix_sec, verify_auth_session_id,
    ReplayCache, DEFAULT_TIME_WINDOW_SEC,
};
use crate::padding::{MimicProfile, PaddingScheme, FIRST_FLIGHT_JITTER_FRAMES};
use crate::tls_frame::{
    build_chrome_client_hello_with_ek, build_server_hello, extract_key_share_mlkem768,
    generate_mlkem768_keypair, mlkem768_decaps, mlkem768_encaps, parse_client_hello,
    parse_server_hello, GROUP_X25519_MLKEM768, MAX_TLS_CIPHERTEXT_LEN, MAX_TLS_PLAINTEXT_LEN,
    MLKEM768_EK_LEN, TLS_CHANGE_CIPHER_SPEC_RECORD, TLS_CONTENT_APPDATA, TLS_CONTENT_CCS,
    TLS_LEGACY_VERSION,
};
use crate::StealthTlsError;

const MAX_PEEK_BYTES: usize = 8192;
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const INNER_HEADER_LEN: usize = 3;
const MAX_INNER_DATA_LEN: usize = MAX_TLS_PLAINTEXT_LEN - INNER_HEADER_LEN;
const MAX_MIMIC_FLIGHT_RECORDS: usize = 16;

pub const KIND_DATA: u8 = 0x01;
pub const KIND_PADDING: u8 = 0x02;
pub const KIND_CLOSE: u8 = 0x03;
pub const KIND_HANDSHAKE_MIMIC: u8 = 0x04;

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
    pub mimic: MimicProfile,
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
            mimic: MimicProfile::default(),
        }
    }

    pub fn with_mimic(mut self, mimic: MimicProfile) -> Self {
        self.mimic = mimic;
        self
    }
}

pub enum AcceptOutcome {
    Authenticated(StealthStream),
    FallbackCompleted,
}

/// Cancel-safe read half of a `StealthStream` owning the TCP `OwnedReadHalf`.
pub struct StealthReader {
    read_half: OwnedReadHalf,
    recv_key: [u8; 32],
    recv_seq: u64,
    seen_app_data: bool,
    seen_initial_ccs: bool,
}

impl Drop for StealthReader {
    fn drop(&mut self) {
        self.recv_key.zeroize();
    }
}

impl StealthReader {
    fn new(read_half: OwnedReadHalf, recv_key: [u8; 32]) -> Self {
        Self {
            read_half,
            recv_key,
            recv_seq: 0,
            seen_app_data: false,
            seen_initial_ccs: false,
        }
    }

    /// Receive the next decrypted application data chunk.
    ///
    /// Transparently skips `KIND_PADDING`, `KIND_HANDSHAKE_MIMIC`, and a single
    /// initial TLS 1.3 middlebox-compatibility `ChangeCipherSpec` record.
    pub async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, StealthTlsError> {
        loop {
            match self.recv_inner_frame().await? {
                None => return Ok(None),
                Some((KIND_DATA, data)) => {
                    self.seen_app_data = true;
                    return Ok(Some(data));
                }
                Some((KIND_PADDING, _)) | Some((KIND_HANDSHAKE_MIMIC, _)) => continue,
                Some((KIND_CLOSE, _)) => return Ok(None),
                Some(_) => return Err(StealthTlsError::InvalidTlsRecord),
            }
        }
    }

    async fn recv_inner_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, StealthTlsError> {
        loop {
            let rec = match read_tls_record(&mut self.read_half).await {
                Ok(r) => r,
                Err(StealthTlsError::Io(e))
                    if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            if rec[0] == TLS_CONTENT_CCS {
                if !self.seen_app_data
                    && !self.seen_initial_ccs
                    && rec.as_slice() == TLS_CHANGE_CIPHER_SPEC_RECORD
                {
                    self.seen_initial_ccs = true;
                    continue;
                }
                return Err(StealthTlsError::InvalidTlsRecord);
            }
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

            if pt.len() > MAX_TLS_PLAINTEXT_LEN {
                return Err(StealthTlsError::FrameTooLarge);
            }
            if pt.len() < INNER_HEADER_LEN {
                return Err(StealthTlsError::InvalidTlsRecord);
            }
            let kind = pt[0];
            let dlen = u16::from_be_bytes([pt[1], pt[2]]) as usize;
            if pt.len() < INNER_HEADER_LEN + dlen {
                return Err(StealthTlsError::InvalidTlsRecord);
            }
            return Ok(Some((kind, pt[INNER_HEADER_LEN..INNER_HEADER_LEN + dlen].to_vec())));
        }
    }
}

/// Cancel-safe write half of a `StealthStream` owning the TCP `OwnedWriteHalf`.
pub struct StealthWriter {
    write_half: OwnedWriteHalf,
    send_key: [u8; 32],
    send_seq: u64,
    padding: PaddingScheme,
    outbound_index: usize,
}

impl Drop for StealthWriter {
    fn drop(&mut self) {
        self.send_key.zeroize();
    }
}

impl StealthWriter {
    fn new(write_half: OwnedWriteHalf, send_key: [u8; 32], padding: PaddingScheme) -> Self {
        Self {
            write_half,
            send_key,
            send_seq: 0,
            padding,
            outbound_index: 0,
        }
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
        self.write_half.flush().await?;
        Ok(())
    }

    pub async fn send_close(&mut self) -> Result<(), StealthTlsError> {
        let _ = self.write_inner_frame(KIND_CLOSE, &[], 0).await;
        let _ = self.write_half.flush().await;
        let _ = self.write_half.shutdown().await;
        Ok(())
    }

    async fn emit_server_mimic_flight(&mut self, mimic: &MimicProfile) -> Result<(), StealthTlsError> {
        if !mimic.enabled {
            return Ok(());
        }
        self.write_half
            .write_all(&TLS_CHANGE_CIPHER_SPEC_RECORD)
            .await?;
        let total = mimic.server_flight_ranges.len();
        if total == 0 {
            self.write_inner_frame(KIND_HANDSHAKE_MIMIC, &[0x01], 0)
                .await?;
        } else {
            for (i, &range) in mimic.server_flight_ranges.iter().enumerate() {
                let marker = if i + 1 == total { [0x01] } else { [0x00] };
                let pad_len = MimicProfile::sample_range(range);
                self.write_inner_frame(KIND_HANDSHAKE_MIMIC, &marker, pad_len)
                    .await?;
            }
        }
        self.write_half.flush().await?;
        Ok(())
    }

    async fn emit_client_mimic_finished(&mut self, mimic: &MimicProfile) -> Result<(), StealthTlsError> {
        if !mimic.enabled {
            return Ok(());
        }
        self.write_half
            .write_all(&TLS_CHANGE_CIPHER_SPEC_RECORD)
            .await?;
        let pad_len = MimicProfile::sample_range(mimic.client_finished_range);
        self.write_inner_frame(KIND_HANDSHAKE_MIMIC, &[0x01], pad_len)
            .await?;
        self.write_half.flush().await?;
        Ok(())
    }

    async fn write_inner_frame(
        &mut self,
        kind: u8,
        data: &[u8],
        pad_len: usize,
    ) -> Result<(), StealthTlsError> {
        // Strict RFC 8446 record fragmentation: every TLSInnerPlaintext <= MAX_TLS_PLAINTEXT_LEN.
        if data.is_empty() && pad_len > MAX_INNER_DATA_LEN {
            let mut remaining = pad_len;
            while remaining > 0 {
                let chunk_pad = remaining.min(MAX_INNER_DATA_LEN);
                self.write_single_inner_frame(kind, &[], chunk_pad).await?;
                remaining -= chunk_pad;
            }
            return Ok(());
        }
        if data.len() > MAX_INNER_DATA_LEN || INNER_HEADER_LEN + data.len() + pad_len > MAX_TLS_PLAINTEXT_LEN {
            let mut offset = 0;
            while offset < data.len() {
                let take = (data.len() - offset).min(MAX_INNER_DATA_LEN);
                let is_last = offset + take == data.len();
                let room = MAX_TLS_PLAINTEXT_LEN - INNER_HEADER_LEN - take;
                let this_pad = if is_last { pad_len.min(room) } else { 0 };
                self.write_single_inner_frame(kind, &data[offset..offset + take], this_pad)
                    .await?;
                if is_last && pad_len > this_pad {
                    let mut rem_pad = pad_len - this_pad;
                    while rem_pad > 0 {
                        let cp = rem_pad.min(MAX_INNER_DATA_LEN);
                        self.write_single_inner_frame(KIND_PADDING, &[], cp).await?;
                        rem_pad -= cp;
                    }
                }
                offset += take;
            }
            return Ok(());
        }
        self.write_single_inner_frame(kind, data, pad_len).await
    }

    async fn write_single_inner_frame(
        &mut self,
        kind: u8,
        data: &[u8],
        pad_len: usize,
    ) -> Result<(), StealthTlsError> {
        let pt_len = INNER_HEADER_LEN + data.len() + pad_len;
        if pt_len > MAX_TLS_PLAINTEXT_LEN {
            return Err(StealthTlsError::FrameTooLarge);
        }
        let seq = self.send_seq;
        if kind != KIND_CLOSE && seq < FIRST_FLIGHT_JITTER_FRAMES as u64 {
            let delay = self.padding.sample_iat_jitter();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or(StealthTlsError::CryptoFailure)?;

        let mut pt = Vec::with_capacity(pt_len);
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
        self.write_half.write_all(&rec).await?;
        Ok(())
    }
}

/// Encrypted bidirectional framed stream wrapped in TLS 1.3 Application Data records.
pub struct StealthStream {
    reader: StealthReader,
    writer: StealthWriter,
}

impl StealthStream {
    fn from_tcp(
        tcp: TcpStream,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        padding: PaddingScheme,
    ) -> Self {
        let (read_half, write_half) = tcp.into_split();
        Self {
            reader: StealthReader::new(read_half, recv_key),
            writer: StealthWriter::new(write_half, send_key, padding),
        }
    }

    /// Split into independent cancel-safe `(StealthReader, StealthWriter)` halves
    /// backed by `tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf}`.
    pub fn into_split(self) -> (StealthReader, StealthWriter) {
        (self.reader, self.writer)
    }

    pub async fn connect(
        tcp: TcpStream,
        cfg: &StealthClientConfig,
    ) -> Result<Self, StealthTlsError> {
        Self::connect_with_mimic(tcp, cfg, &MimicProfile::default()).await
    }

    pub async fn connect_with_mimic(
        mut tcp: TcpStream,
        cfg: &StealthClientConfig,
        mimic: &MimicProfile,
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

        let (mlkem_ek, mut mlkem_dk) = generate_mlkem768_keypair();
        let hello = build_chrome_client_hello_with_ek(
            &cfg.server_name,
            &client_random,
            &session_id,
            &e_c_pub,
            Some(&mlkem_ek),
        );
        tcp.write_all(&hello).await?;
        tcp.flush().await?;

        let rec = read_tls_record(&mut tcp).await?;
        let parsed = parse_server_hello(&rec)?;
        if parsed.session_id != session_id {
            mlkem_dk.zeroize();
            return Err(StealthTlsError::AuthenticationFailed);
        }

        let e_s_pk = PublicKey::from(parsed.key_share_x25519);
        let ephem_shared = e_c_secret.diffie_hellman(&e_s_pk).to_bytes();
        let mut pq_shared = if parsed.selected_group == GROUP_X25519_MLKEM768 {
            let pq_ct = parsed
                .key_share_pq_ct
                .as_deref()
                .ok_or(StealthTlsError::MissingKeyShare)?;
            let ss = mlkem768_decaps(&mlkem_dk, pq_ct)?;
            Some(ss)
        } else {
            None
        };
        mlkem_dk.zeroize();
        let (c2s, s2c) = derive_session_keys_hybrid(
            &ephem_shared,
            &static_shared,
            pq_shared.as_ref().map(|s| s.as_slice()),
        );
        if let Some(ref mut ss) = pq_shared {
            ss.zeroize();
        }

        let mut stream = Self::from_tcp(tcp, c2s, s2c, cfg.padding.clone());
        if mimic.enabled {
            // Consume server middlebox CCS + encrypted fake handshake flight.
            let mut seen_mimic = 0usize;
            loop {
                if seen_mimic >= MAX_MIMIC_FLIGHT_RECORDS {
                    return Err(StealthTlsError::InvalidTlsRecord);
                }
                match stream.reader.recv_inner_frame().await? {
                    Some((KIND_HANDSHAKE_MIMIC, data)) => {
                        seen_mimic += 1;
                        if data.as_slice() == [0x01] {
                            break;
                        }
                    }
                    _ => return Err(StealthTlsError::InvalidTlsRecord),
                }
            }
            stream.writer.emit_client_mimic_finished(mimic).await?;
        }
        Ok(stream)
    }

    /// Server-side accept with bounded peek and transparent fallback splicing on ANY failure.
    pub async fn accept_or_fallback(
        mut tcp: TcpStream,
        cfg: &StealthServerConfig,
    ) -> Result<AcceptOutcome, StealthTlsError> {
        let mut peek = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];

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

        let (pq_shared, pq_ct) = match extract_key_share_mlkem768(&peek).ok().flatten() {
            Some(hybrid) if hybrid.len() == MLKEM768_EK_LEN + 32 => {
                match mlkem768_encaps(&hybrid[..MLKEM768_EK_LEN]) {
                    Ok((ss, ct)) => (Some(ss), Some(ct)),
                    Err(_) => (None, None),
                }
            }
            _ => (None, None),
        };
        let mut pq_shared = pq_shared;

        let e_s_secret = StaticSecret::random_from_rng(OsRng);
        let e_s_pub = PublicKey::from(&e_s_secret).to_bytes();
        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random);
        let sh = build_server_hello(&server_random, &session_id, &e_s_pub, pq_ct.as_deref());
        tcp.write_all(&sh).await?;
        tcp.flush().await?;

        let c_ephem_pk = PublicKey::from(c_ephem_pub);
        let ephem_shared = e_s_secret.diffie_hellman(&c_ephem_pk).to_bytes();
        let (c2s, s2c) = derive_session_keys_hybrid(
            &ephem_shared,
            &static_shared,
            pq_shared.as_ref().map(|s| s.as_slice()),
        );
        if let Some(ref mut ss) = pq_shared {
            ss.zeroize();
        }

        let mut stream = Self::from_tcp(tcp, s2c, c2s, cfg.padding.clone());
        stream.writer.emit_server_mimic_flight(&cfg.mimic).await?;
        Ok(AcceptOutcome::Authenticated(stream))
    }

    pub async fn send_data(&mut self, data: &[u8]) -> Result<(), StealthTlsError> {
        self.writer.send_data(data).await
    }

    pub async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, StealthTlsError> {
        self.reader.recv_data().await
    }

    pub async fn send_close(&mut self) -> Result<(), StealthTlsError> {
        self.writer.send_close().await
    }
}

async fn read_tls_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, StealthTlsError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if body_len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(StealthTlsError::FrameTooLarge);
    }
    let mut rec = Vec::with_capacity(5 + body_len);
    rec.extend_from_slice(&header);
    rec.resize(5 + body_len, 0);
    reader.read_exact(&mut rec[5..]).await?;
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
