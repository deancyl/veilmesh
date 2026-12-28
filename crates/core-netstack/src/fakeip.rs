use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

use crate::NetstackError;

/// Base network address for FakeIP allocation (`198.18.0.0/15`, RFC 2544 benchmarking space).
pub const FAKEIP_BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
/// Prefix mask for `198.18.0.0/15`.
pub const FAKEIP_MASK: u32 = 0xFFFE_0000;
/// First allocatable offset (skips `.0.0` network and `.0.1` synthetic gateway).
const FIRST_OFFSET: u32 = 2;
/// Last allocatable offset (skips `198.19.255.255` broadcast).
const LAST_OFFSET: u32 = 0x0001_FFFE;
/// Total number of usable addresses inside `198.18.0.0/15`.
pub const MAX_FAKEIP_CAPACITY: usize = (LAST_OFFSET - FIRST_OFFSET + 1) as usize;
/// Default bounded LRU capacity tuned for iOS NetworkExtension `<20MB` RSS budget.
pub const DEFAULT_FAKEIP_CAPACITY: usize = 4096;

#[derive(Debug, Clone)]
struct FakeIpEntry {
    domain: String,
    last_used_seq: u64,
}

/// Deterministic, bounded-memory FakeIP allocator in `198.18.0.0/15` with strict LRU eviction.
#[derive(Debug)]
pub struct FakeIpPool {
    max_entries: usize,
    next_offset: u32,
    seq: u64,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_entry: HashMap<Ipv4Addr, FakeIpEntry>,
    lru_order: BTreeMap<u64, Ipv4Addr>,
}

impl FakeIpPool {
    /// Creates a new bounded FakeIP pool with `max_entries` capacity.
    pub fn new(max_entries: usize) -> Result<Self, NetstackError> {
        if max_entries == 0 || max_entries > MAX_FAKEIP_CAPACITY {
            return Err(NetstackError::InvalidCapacity(max_entries));
        }
        Ok(Self {
            max_entries,
            next_offset: FIRST_OFFSET,
            seq: 0,
            domain_to_ip: HashMap::with_capacity(max_entries.min(1024)),
            ip_to_entry: HashMap::with_capacity(max_entries.min(1024)),
            lru_order: BTreeMap::new(),
        })
    }

    /// Creates a pool using [`DEFAULT_FAKEIP_CAPACITY`] (4096 entries).
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_FAKEIP_CAPACITY).expect("default FakeIP capacity is valid")
    }

    /// Returns `true` if `ip` falls inside `198.18.0.0/15`.
    pub fn contains_ip(ip: Ipv4Addr) -> bool {
        (u32::from(ip) & FAKEIP_MASK) == FAKEIP_BASE
    }

    /// Normalizes a DNS domain name (ASCII lowercase, trims whitespace and trailing dot).
    pub fn normalize_domain(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Allocates or retrieves the FakeIP assigned to `domain`.
    ///
    /// When the pool is full, the least-recently-used entry is evicted and its IP is reused
    /// deterministically so heap usage remains strictly bounded.
    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let key = Self::normalize_domain(domain);
        if let Some(&existing_ip) = self.domain_to_ip.get(&key) {
            self.touch_ip(existing_ip);
            return existing_ip;
        }

        let ip = if self.ip_to_entry.len() >= self.max_entries {
            self.evict_lru()
        } else {
            self.allocate_fresh_ip()
        };

        let seq = self.next_seq();
        self.domain_to_ip.insert(key.clone(), ip);
        self.ip_to_entry.insert(
            ip,
            FakeIpEntry {
                domain: key,
                last_used_seq: seq,
            },
        );
        self.lru_order.insert(seq, ip);
        ip
    }

    /// Reverse-looks up the domain for `ip`, refreshing its LRU position on hit.
    pub fn lookup_domain(&mut self, ip: Ipv4Addr) -> Option<String> {
        let domain = self.ip_to_entry.get(&ip)?.domain.clone();
        self.touch_ip(ip);
        Some(domain)
    }

    /// Reverse-looks up the domain for `ip` without mutating LRU state.
    pub fn peek_domain(&self, ip: Ipv4Addr) -> Option<&str> {
        self.ip_to_entry.get(&ip).map(|e| e.domain.as_str())
    }

    /// Forward-looks up the FakeIP for `domain`, refreshing its LRU position on hit.
    pub fn lookup_ip(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let key = Self::normalize_domain(domain);
        let ip = *self.domain_to_ip.get(&key)?;
        self.touch_ip(ip);
        Some(ip)
    }

    pub fn len(&self) -> usize {
        self.ip_to_entry.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ip_to_entry.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    pub fn clear(&mut self) {
        self.next_offset = FIRST_OFFSET;
        self.seq = 0;
        self.domain_to_ip.clear();
        self.ip_to_entry.clear();
        self.lru_order.clear();
    }

    /// Conservative upper-bound estimate of heap memory retained by entries.
    pub fn estimated_bytes(&self) -> usize {
        let mut bytes = 0usize;
        for entry in self.ip_to_entry.values() {
            // Domain stored twice (forward map key + reverse entry) + map/btree node overhead.
            bytes += entry.domain.len() * 2 + 128;
        }
        bytes
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn touch_ip(&mut self, ip: Ipv4Addr) {
        let new_seq = self.next_seq();
        if let Some(entry) = self.ip_to_entry.get_mut(&ip) {
            self.lru_order.remove(&entry.last_used_seq);
            entry.last_used_seq = new_seq;
            self.lru_order.insert(new_seq, ip);
        }
    }

    fn allocate_fresh_ip(&mut self) -> Ipv4Addr {
        loop {
            let candidate = Ipv4Addr::from(FAKEIP_BASE | self.next_offset);
            self.next_offset = if self.next_offset >= LAST_OFFSET {
                FIRST_OFFSET
            } else {
                self.next_offset + 1
            };
            if !self.ip_to_entry.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn evict_lru(&mut self) -> Ipv4Addr {
        let (&oldest_seq, &oldest_ip) = self
            .lru_order
            .iter()
            .next()
            .expect("evict_lru called on non-empty pool");
        self.lru_order.remove(&oldest_seq);
        if let Some(removed) = self.ip_to_entry.remove(&oldest_ip) {
            self.domain_to_ip.remove(&removed.domain);
        }
        oldest_ip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_allocation_and_normalization() {
        let mut pool = FakeIpPool::new(4).unwrap();
        let a = pool.allocate("Example.COM.");
        let b = pool.allocate("example.com");
        assert_eq!(a, b);
        assert_eq!(a, Ipv4Addr::new(198, 18, 0, 2));
        assert!(FakeIpPool::contains_ip(a));
        assert!(!FakeIpPool::contains_ip(Ipv4Addr::new(198, 20, 0, 1)));
        assert_eq!(pool.peek_domain(a), Some("example.com"));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn lru_eviction_and_ip_reuse() {
        let mut pool = FakeIpPool::new(3).unwrap();
        let ip_a = pool.allocate("a.example");
        let ip_b = pool.allocate("b.example");
        let ip_c = pool.allocate("c.example");
        assert_eq!(pool.len(), 3);

        // Touch `a.example` so `b.example` becomes the oldest entry.
        assert_eq!(pool.lookup_domain(ip_a).as_deref(), Some("a.example"));

        let ip_d = pool.allocate("d.example");
        assert_eq!(pool.len(), 3);
        assert_eq!(ip_d, ip_b, "evicted LRU IP should be reused");
        assert_eq!(pool.lookup_ip("b.example"), None);
        assert_eq!(pool.lookup_ip("a.example"), Some(ip_a));
        assert_eq!(pool.lookup_ip("c.example"), Some(ip_c));
        assert_eq!(pool.lookup_ip("d.example"), Some(ip_d));
    }

    #[test]
    fn bounded_capacity_under_heavy_churn() {
        let mut pool = FakeIpPool::new(64).unwrap();
        for i in 0..5000 {
            let ip = pool.allocate(&format!("host-{i}.internal"));
            assert!(FakeIpPool::contains_ip(ip));
            assert!(pool.len() <= 64);
        }
        assert_eq!(pool.len(), 64);
        assert!(pool.estimated_bytes() < 64 * 1024);
    }

    #[test]
    fn rejects_invalid_capacity() {
        assert_eq!(
            FakeIpPool::new(0).unwrap_err(),
            NetstackError::InvalidCapacity(0)
        );
        assert!(FakeIpPool::new(MAX_FAKEIP_CAPACITY + 1).is_err());
    }
}
