use std::net::SocketAddr;
use std::time::Duration;

use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls_frame::{
    build_chrome_client_hello, TLS_CONTENT_APPDATA, TLS_CONTENT_CCS, TLS_CONTENT_HANDSHAKE,
};

/// Maximum allowed per-frame inter-arrival time (IAT) micro-jitter in milliseconds.
pub const MAX_IAT_JITTER_MS: u16 = 40;

/// Number of initial framed outbound writes eligible for IAT micro-jitter.
pub const FIRST_FLIGHT_JITTER_FRAMES: usize = 6;

/// AnyTLS-style initial record fragmentation and padding scheme to disrupt
/// nested TLS-in-TLS handshake length fingerprints.
#[derive(Debug, Clone)]
pub struct PaddingScheme {
    /// Number of initial outbound data writes to fragment & pad.
    pub initial_packets: usize,
    /// Minimum chunk size when splitting an initial outbound payload.
    pub min_chunk: usize,
    /// Maximum chunk size when splitting an initial outbound payload.
    pub max_chunk: usize,
    /// Minimum random padding frame/bytes added to initial outbound writes.
    pub pad_min: usize,
    /// Maximum random padding frame/bytes added to initial outbound writes.
    pub pad_max: usize,
    /// Upper bound (in ms, clamped to `0..=40`) for random micro-delay applied
    /// to the first 6 framed outbound writes. Defaults to `0` (disabled).
    pub iat_jitter_ms: u16,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self {
            initial_packets: 6,
            min_chunk: 64,
            max_chunk: 256,
            pad_min: 32,
            pad_max: 240,
            iat_jitter_ms: 0,
        }
    }
}

impl PaddingScheme {
    /// Decide chunk lengths for an initial packet.
    pub fn split_payload<'a>(&self, data: &'a [u8], packet_index: usize) -> Vec<&'a [u8]> {
        if packet_index >= self.initial_packets || data.len() <= self.min_chunk {
            return vec![data];
        }
        let mut chunks = Vec::new();
        let mut offset = 0;
        let max_c = self.max_chunk.max(self.min_chunk);
        while offset < data.len() {
            let remaining = data.len() - offset;
            let len = if remaining <= self.min_chunk {
                remaining
            } else {
                OsRng.gen_range(self.min_chunk..=max_c.min(remaining))
            };
            chunks.push(&data[offset..offset + len]);
            offset += len;
        }
        chunks
    }

    /// Random padding length for a given outbound packet index.
    pub fn pad_len(&self, packet_index: usize) -> usize {
        if packet_index >= self.initial_packets || self.pad_max == 0 {
            return 0;
        }
        let min_p = self.pad_min.min(self.pad_max);
        OsRng.gen_range(min_p..=self.pad_max)
    }

    /// Return `iat_jitter_ms` clamped to `0..=MAX_IAT_JITTER_MS` (`0..=40`).
    pub fn clamped_iat_jitter_ms(&self) -> u16 {
        self.iat_jitter_ms.min(MAX_IAT_JITTER_MS)
    }

    /// Builder-style setter clamping `ms` to `0..=MAX_IAT_JITTER_MS`.
    pub fn with_iat_jitter_ms(mut self, ms: u16) -> Self {
        self.iat_jitter_ms = ms.min(MAX_IAT_JITTER_MS);
        self
    }

    /// Sample a bounded random micro-delay in `0..=clamped_iat_jitter_ms()` ms.
    /// Returns [`Duration::ZERO`] when `iat_jitter_ms` is `0`.
    pub fn sample_iat_jitter(&self) -> Duration {
        let max_ms = self.clamped_iat_jitter_ms();
        if max_ms == 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(OsRng.gen_range(0..=max_ms) as u64)
        }
    }
}

/// TLS 1.3 post-ServerHello middlebox-compatibility ChangeCipherSpec and
/// encrypted handshake flight mimicry profile.
#[derive(Debug, Clone)]
pub struct MimicProfile {
    /// Emit CCS + fake encrypted handshake flight after ServerHello.
    pub enabled: bool,
    /// Padding byte-length ranges `(min, max)` for each server fake handshake
    /// record (`EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished`).
    pub server_flight_ranges: Vec<(usize, usize)>,
    /// Padding byte-length range `(min, max)` for the client fake `Finished` record.
    pub client_finished_range: (usize, usize),
}

impl Default for MimicProfile {
    fn default() -> Self {
        Self {
            enabled: true,
            server_flight_ranges: vec![
                (120, 260),   // EncryptedExtensions
                (2200, 3400), // Certificate chain
                (240, 280),   // CertificateVerify
                (48, 64),     // Finished
            ],
            client_finished_range: (48, 64),
        }
    }
}

impl MimicProfile {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            server_flight_ranges: Vec::new(),
            client_finished_range: (0, 0),
        }
    }

    pub fn sample_range(range: (usize, usize)) -> usize {
        let (min_v, max_v) = (range.0.min(range.1), range.0.max(range.1));
        if max_v == 0 {
            0
        } else {
            OsRng.gen_range(min_v..=max_v)
        }
    }

    /// Probe a target TLS server's first handshake flight record lengths and build
    /// a calibrated `MimicProfile`. Falls back to [`Self::default`] on timeout or error.
    pub async fn calibrate_from_target(addr: SocketAddr, sni: &str, timeout: Duration) -> Self {
        let result = tokio::time::timeout(timeout, async {
            let mut tcp = TcpStream::connect(addr).await.ok()?;
            let mut client_random = [0u8; 32];
            let mut session_id = [0u8; 32];
            let mut x25519_pub = [0u8; 32];
            OsRng.fill_bytes(&mut client_random);
            OsRng.fill_bytes(&mut session_id);
            OsRng.fill_bytes(&mut x25519_pub);
            let ch = build_chrome_client_hello(sni, &client_random, &session_id, &x25519_pub);
            tcp.write_all(&ch).await.ok()?;
            tcp.flush().await.ok()?;

            let mut flight_ranges = Vec::new();
            let mut header = [0u8; 5];
            let mut seen_appdata = false;
            let per_record_idle = timeout.min(Duration::from_millis(300));
            for _ in 0..8 {
                let read_hdr = if seen_appdata {
                    match tokio::time::timeout(per_record_idle, tcp.read_exact(&mut header)).await {
                        Ok(Ok(_)) => true,
                        _ => false,
                    }
                } else {
                    tcp.read_exact(&mut header).await.is_ok()
                };
                if !read_hdr {
                    break;
                }
                let content_type = header[0];
                let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                if rec_len > 16384 + 256 {
                    break;
                }
                let mut body = vec![0u8; rec_len];
                if tcp.read_exact(&mut body).await.is_err() {
                    break;
                }
                match content_type {
                    TLS_CONTENT_HANDSHAKE | TLS_CONTENT_CCS => continue,
                    TLS_CONTENT_APPDATA => {
                        seen_appdata = true;
                        let margin = (rec_len / 12).clamp(8, 128);
                        let min_l = rec_len.saturating_sub(margin).max(16);
                        let max_l = rec_len.saturating_add(margin);
                        flight_ranges.push((min_l, max_l));
                    }
                    _ => break,
                }
            }
            if flight_ranges.is_empty() {
                None
            } else {
                Some(Self {
                    enabled: true,
                    server_flight_ranges: flight_ranges,
                    client_finished_range: Self::default().client_finished_range,
                })
            }
        })
        .await;
        result.ok().flatten().unwrap_or_default()
    }
}
