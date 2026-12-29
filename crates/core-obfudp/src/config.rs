use rand::rngs::OsRng;
use rand::Rng;

const HEADER_RANGE_SPAN: u32 = 0x0000_0FFF;
const MIN_SAFE_HEADER_BASE: u32 = 16;

/// USENIX'23 compliant preamble shaping mode.
/// Avoids pure random high-entropy junk packets that can be fingerprinted by
/// entropy-based UDP censorship classifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PreambleMode {
    MimicQuic = 0,
    MimicStun = 1,
    MimicDns = 2,
    #[default]
    AdaptiveLowEntropy = 3,
}

impl PreambleMode {
    pub fn from_u8(v: u8) -> Self {
        match v % 4 {
            0 => Self::MimicQuic,
            1 => Self::MimicStun,
            2 => Self::MimicDns,
            _ => Self::AdaptiveLowEntropy,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MimicQuic => "quic",
            Self::MimicStun => "stun",
            Self::MimicDns => "dns",
            Self::AdaptiveLowEntropy => "adaptive-low-entropy",
        }
    }
}

/// PSK-derived obfuscation parameters for domestic P2P UDP packets (v3).
/// Guarantees header ranges are mutually non-overlapping and never match
/// WireGuard's fixed 0x01..0x04 values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObfConfig {
    /// Handshake initiation magic header base (4 bytes, LE of `h1_range.0`).
    pub h1: [u8; 4],
    /// Handshake response magic header base (4 bytes, LE of `h2_range.0`).
    pub h2: [u8; 4],
    /// Encrypted transport data magic header base (4 bytes, LE of `h3_range.0`).
    pub h3: [u8; 4],
    /// Reserved cookie / retry magic header base (4 bytes, LE of `h4_range.0`).
    pub h4: [u8; 4],
    /// Non-overlapping inclusive LE u32 header range for handshake initiation.
    pub h1_range: (u32, u32),
    /// Non-overlapping inclusive LE u32 header range for handshake response.
    pub h2_range: (u32, u32),
    /// Non-overlapping inclusive LE u32 header range for transport frames.
    pub h3_range: (u32, u32),
    /// Non-overlapping inclusive LE u32 header range for stateless DoS cookies.
    pub h4_range: (u32, u32),
    /// BLAKE3 keyed-hash key used to XOR-mask the 16-byte transport header.
    pub header_mask_key: [u8; 32],
    /// Number of preamble packets emitted before handshake initiation.
    pub junk_count: u8,
    /// Minimum size (bytes) of each preamble packet.
    pub junk_min: usize,
    /// Maximum size (bytes) of each preamble packet.
    pub junk_max: usize,
    /// Minimum random trailing padding inside AEAD transport payloads.
    pub pad_min: usize,
    /// Maximum random trailing padding inside AEAD transport payloads.
    pub pad_max: usize,
    /// Inter-arrival micro-jitter ceiling in milliseconds.
    pub iat_jitter_ms: u16,
    /// Hole-punch burst packet count per candidate.
    pub burst_count: u8,
    /// Preamble packet shaping strategy.
    pub preamble_mode: PreambleMode,
}

impl ObfConfig {
    pub fn derive_from_psk(psk: &[u8; 32]) -> Self {
        let mut used: Vec<(u32, u32)> = Vec::with_capacity(4);
        let h1_range = derive_unique_range(psk, b"veilmesh-obfudp-h1-v3", &mut used);
        let h2_range = derive_unique_range(psk, b"veilmesh-obfudp-h2-v3", &mut used);
        let h3_range = derive_unique_range(psk, b"veilmesh-obfudp-h3-v3", &mut used);
        let h4_range = derive_unique_range(psk, b"veilmesh-obfudp-h4-v3", &mut used);

        let mut mask_hasher = blake3::Hasher::new();
        mask_hasher.update(psk);
        mask_hasher.update(b"veilmesh-obfudp-hdr-mask-v3");
        let header_mask_key = *mask_hasher.finalize().as_bytes();

        Self {
            h1: h1_range.0.to_le_bytes(),
            h2: h2_range.0.to_le_bytes(),
            h3: h3_range.0.to_le_bytes(),
            h4: h4_range.0.to_le_bytes(),
            h1_range,
            h2_range,
            h3_range,
            h4_range,
            header_mask_key,
            junk_count: 3,
            junk_min: 32,
            junk_max: 128,
            pad_min: 0,
            pad_max: 48,
            iat_jitter_ms: 8,
            burst_count: 2,
            preamble_mode: PreambleMode::AdaptiveLowEntropy,
        }
    }

    pub fn matches_h1(&self, b: &[u8]) -> bool {
        matches_range(b, self.h1_range)
    }

    pub fn matches_h2(&self, b: &[u8]) -> bool {
        matches_range(b, self.h2_range)
    }

    pub fn matches_h3(&self, b: &[u8]) -> bool {
        matches_range(b, self.h3_range)
    }

    pub fn matches_h4(&self, b: &[u8]) -> bool {
        matches_range(b, self.h4_range)
    }

    pub fn pick_h1(&self) -> [u8; 4] {
        pick_in_range(self.h1_range)
    }

    pub fn pick_h2(&self) -> [u8; 4] {
        pick_in_range(self.h2_range)
    }

    pub fn pick_h3(&self) -> [u8; 4] {
        pick_in_range(self.h3_range)
    }

    pub fn pick_h4(&self) -> [u8; 4] {
        pick_in_range(self.h4_range)
    }

    /// Derive the 16-byte XOR mask from the first 16 bytes of AEAD ciphertext.
    pub fn header_mask16(&self, ct_prefix: &[u8; 16]) -> [u8; 16] {
        let digest = blake3::keyed_hash(&self.header_mask_key, ct_prefix);
        let mut mask = [0u8; 16];
        mask.copy_from_slice(&digest.as_bytes()[0..16]);
        mask
    }

    /// Unmask the 16-byte plaintext transport header from a v3 wire packet
    /// using `packet[16..32]` as the BLAKE3 keyed-hash input.
    pub fn unmask_header(&self, packet: &[u8]) -> Option<[u8; 16]> {
        if packet.len() < 32 {
            return None;
        }
        let ct_prefix: &[u8; 16] = packet[16..32].try_into().ok()?;
        let mask = self.header_mask16(ct_prefix);
        let mut hdr = [0u8; 16];
        for i in 0..16 {
            hdr[i] = packet[i] ^ mask[i];
        }
        Some(hdr)
    }

    /// Generate USENIX'23 compliant low-entropy / protocol-mimic preamble packets
    /// to prepend before handshake initiation.
    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut packets = Vec::with_capacity(self.junk_count as usize);
        let min_len = self.junk_min.max(8);
        let max_len = self.junk_max.max(min_len);
        for idx in 0..self.junk_count {
            let len = OsRng.gen_range(min_len..=max_len);
            let mode = match self.preamble_mode {
                PreambleMode::AdaptiveLowEntropy => match idx % 3 {
                    0 => PreambleMode::MimicQuic,
                    1 => PreambleMode::MimicStun,
                    _ => PreambleMode::MimicDns,
                },
                other => other,
            };
            let mut pkt = build_low_entropy_preamble(mode, len);
            // Prevent accidental collision with real protocol magic header ranges.
            let mut guard = 0u8;
            while pkt.len() >= 4 && self.matches_any_header(&pkt[..4]) {
                guard = guard.wrapping_add(1);
                pkt[0] = pkt[0].wrapping_add(1);
                if guard == 0 {
                    pkt[..4].copy_from_slice(b"GET ");
                    break;
                }
            }
            packets.push(pkt);
        }
        packets
    }

    pub fn matches_any_header(&self, prefix: &[u8]) -> bool {
        self.matches_h1(prefix)
            || self.matches_h2(prefix)
            || self.matches_h3(prefix)
            || self.matches_h4(prefix)
    }

    pub fn random_pad_len(&self) -> usize {
        if self.pad_max <= self.pad_min {
            return self.pad_min;
        }
        OsRng.gen_range(self.pad_min..=self.pad_max)
    }
}

fn matches_range(b: &[u8], range: (u32, u32)) -> bool {
    if b.len() < 4 {
        return false;
    }
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    v >= range.0 && v <= range.1
}

fn pick_in_range(range: (u32, u32)) -> [u8; 4] {
    if range.1 <= range.0 {
        return range.0.to_le_bytes();
    }
    OsRng.gen_range(range.0..=range.1).to_le_bytes()
}

fn ranges_overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    !(a.1 < b.0 || a.0 > b.1)
}

fn derive_unique_range(psk: &[u8; 32], label: &[u8], used: &mut Vec<(u32, u32)>) -> (u32, u32) {
    let max_base = u32::MAX - HEADER_RANGE_SPAN;
    let mut attempt: u32 = 0;
    loop {
        let mut hasher = blake3::Hasher::new();
        hasher.update(psk);
        hasher.update(label);
        hasher.update(&attempt.to_le_bytes());
        let out = hasher.finalize();
        let b = out.as_bytes();
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let lo = raw.clamp(MIN_SAFE_HEADER_BASE, max_base);
        let cand = (lo, lo + HEADER_RANGE_SPAN);
        if used.iter().all(|&existing| !ranges_overlap(cand, existing)) {
            used.push(cand);
            return cand;
        }
        attempt = attempt.wrapping_add(1);
    }
}

fn build_low_entropy_preamble(mode: PreambleMode, len: usize) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(len);
    match mode {
        PreambleMode::MimicQuic => {
            // QUIC v1 Initial long header style + printable ASCII metadata tail.
            const QUIC_HDR: &[u8] = &[
                0xC3, // Long header, fixed bit, Initial packet
                0x00, 0x00, 0x00, 0x01, // QUIC v1
                0x08, // DCID length
                0x41, 0x42, 0x43, 0x44, 0x30, 0x31, 0x32, 0x33, // ASCII DCID
                0x00, // SCID length
                0x00, // Token length
            ];
            let copy_len = QUIC_HDR.len().min(len);
            pkt.extend_from_slice(&QUIC_HDR[..copy_len]);
            fill_ascii_pattern(&mut pkt, len, b"sni=www.example.com alpn=h3 ");
        }
        PreambleMode::MimicStun => {
            // RFC 5389 STUN Binding Request header + SOFTWARE attribute ASCII.
            let attr_len = len.saturating_sub(20).min(u16::MAX as usize) as u16;
            let mut hdr = [0u8; 20];
            hdr[0] = 0x00;
            hdr[1] = 0x01; // Binding Request
            let len_bytes = attr_len.to_be_bytes();
            hdr[2] = len_bytes[0];
            hdr[3] = len_bytes[1];
            hdr[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // Magic cookie
            // Low-entropy printable ASCII transaction ID
            hdr[8..20].copy_from_slice(b"STUNREQ00001");
            let copy_len = hdr.len().min(len);
            pkt.extend_from_slice(&hdr[..copy_len]);
            fill_ascii_pattern(&mut pkt, len, b"software=veil-client-ok ");
        }
        PreambleMode::MimicDns | PreambleMode::AdaptiveLowEntropy => {
            // RFC 1035 DNS standard query header + ASCII QNAME.
            const DNS_PREFIX: &[u8] = &[
                0x1A, 0x2B, // Transaction ID
                0x01, 0x00, // Standard query, recursion desired
                0x00, 0x01, // QDCOUNT = 1
                0x00, 0x00, // ANCOUNT = 0
                0x00, 0x00, // NSCOUNT = 0
                0x00, 0x00, // ARCOUNT = 0
                0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c',
                b'o', b'm', 0x00, // QNAME
                0x00, 0x01, // QTYPE = A
                0x00, 0x01, // QCLASS = IN
            ];
            let copy_len = DNS_PREFIX.len().min(len);
            pkt.extend_from_slice(&DNS_PREFIX[..copy_len]);
            fill_ascii_pattern(&mut pkt, len, b"dns-query-keepalive ");
        }
    }
    // Slight non-zero jitter in a trailing space/digit preserves variety while keeping low entropy.
    if pkt.len() > 24 {
        let digit = b'0' + (OsRng.gen::<u8>() % 10);
        let last = pkt.len() - 1;
        pkt[last] = digit;
    }
    pkt
}

fn fill_ascii_pattern(buf: &mut Vec<u8>, target_len: usize, pattern: &[u8]) {
    while buf.len() < target_len {
        let remaining = target_len - buf.len();
        let take = remaining.min(pattern.len());
        buf.extend_from_slice(&pattern[..take]);
    }
}
