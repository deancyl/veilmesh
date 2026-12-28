use rand::rngs::OsRng;
use rand::Rng;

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
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self {
            initial_packets: 6,
            min_chunk: 64,
            max_chunk: 256,
            pad_min: 32,
            pad_max: 240,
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
}
