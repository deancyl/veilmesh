use rand::rngs::OsRng;
use rand::Rng;

/// PSK-derived obfuscation parameters for domestic P2P UDP packets.
/// Guarantees headers never match WireGuard's fixed 0x01..0x04 values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObfConfig {
    /// Handshake initiation magic header (4 bytes).
    pub h1: [u8; 4],
    /// Handshake response magic header (4 bytes).
    pub h2: [u8; 4],
    /// Encrypted transport data magic header (4 bytes).
    pub h3: [u8; 4],
    /// Reserved cookie / retry magic header (4 bytes).
    pub h4: [u8; 4],
    /// Number of random junk packets emitted before handshake initiation.
    pub junk_count: u8,
    /// Minimum size (bytes) of each junk packet.
    pub junk_min: usize,
    /// Maximum size (bytes) of each junk packet.
    pub junk_max: usize,
    /// Minimum random trailing padding inside AEAD transport payloads.
    pub pad_min: usize,
    /// Maximum random trailing padding inside AEAD transport payloads.
    pub pad_max: usize,
}

impl ObfConfig {
    pub fn derive_from_psk(psk: &[u8; 32]) -> Self {
        let mut used: Vec<[u8; 4]> = Vec::with_capacity(4);
        let h1 = derive_unique_header(psk, b"veilmesh-obfudp-h1", &mut used);
        let h2 = derive_unique_header(psk, b"veilmesh-obfudp-h2", &mut used);
        let h3 = derive_unique_header(psk, b"veilmesh-obfudp-h3", &mut used);
        let h4 = derive_unique_header(psk, b"veilmesh-obfudp-h4", &mut used);

        Self {
            h1,
            h2,
            h3,
            h4,
            junk_count: 3,
            junk_min: 32,
            junk_max: 128,
            pad_min: 0,
            pad_max: 48,
        }
    }

    /// Generate high-entropy junk packets to prepend before handshake initiation.
    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        let mut packets = Vec::with_capacity(self.junk_count as usize);
        let min_len = self.junk_min.max(8);
        let max_len = self.junk_max.max(min_len);
        for _ in 0..self.junk_count {
            let len = OsRng.gen_range(min_len..=max_len);
            let mut pkt = vec![0u8; len];
            OsRng.fill(&mut pkt[..]);
            // Prevent accidental collision with real protocol magic headers.
            while pkt.len() >= 4 && self.matches_any_header(&pkt[..4]) {
                OsRng.fill(&mut pkt[..4]);
            }
            packets.push(pkt);
        }
        packets
    }

    pub fn matches_any_header(&self, prefix: &[u8]) -> bool {
        if prefix.len() < 4 {
            return false;
        }
        let h: [u8; 4] = [prefix[0], prefix[1], prefix[2], prefix[3]];
        h == self.h1 || h == self.h2 || h == self.h3 || h == self.h4
    }

    pub fn random_pad_len(&self) -> usize {
        if self.pad_max <= self.pad_min {
            return self.pad_min;
        }
        OsRng.gen_range(self.pad_min..=self.pad_max)
    }
}

fn is_forbidden_wg_header(h: &[u8; 4]) -> bool {
    h[1] == 0 && h[2] == 0 && h[3] == 0 && matches!(h[0], 1..=4)
}

fn derive_unique_header(psk: &[u8; 32], label: &[u8], used: &mut Vec<[u8; 4]>) -> [u8; 4] {
    let mut attempt: u32 = 0;
    loop {
        let mut hasher = blake3::Hasher::new();
        hasher.update(psk);
        hasher.update(label);
        hasher.update(&attempt.to_le_bytes());
        let out = hasher.finalize();
        let b = out.as_bytes();
        let cand = [b[0], b[1], b[2], b[3]];
        if !is_forbidden_wg_header(&cand) && !used.contains(&cand) {
            used.push(cand);
            return cand;
        }
        attempt = attempt.wrapping_add(1);
    }
}
