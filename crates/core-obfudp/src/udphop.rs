//! Time-sliced, keyed-BLAKE3 UDP port-hopping schedule (`udphop`).
//!
//! Both peers derive the exact same deterministic port sequence from the shared
//! 32-byte PSK without exchanging extra control messages. A configurable grace
//! window around each epoch boundary accepts both the current and adjacent
//! epoch ports to absorb clock skew and in-flight packets.

use crate::config::ObfConfig;

const DOMAIN_SEP: &[u8] = b"veilmesh-udphop-v1";

/// Port-hopping schedule parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHopConfig {
    /// Inclusive lower bound of the UDP port range (`>= 1024`).
    pub port_start: u16,
    /// Inclusive upper bound of the UDP port range (`> port_start`).
    pub port_end: u16,
    /// Duration of each hopping epoch in seconds (`>= 10`).
    pub interval_secs: u64,
    /// Boundary overlap window in seconds (`<= interval_secs / 3`).
    pub grace_secs: u64,
}

impl UdpHopConfig {
    /// Validate safety and anti-overlap bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.port_start < 1024 {
            return Err(format!(
                "port_start ({}) must be >= 1024",
                self.port_start
            ));
        }
        if self.port_start >= self.port_end {
            return Err(format!(
                "port_start ({}) must be < port_end ({})",
                self.port_start, self.port_end
            ));
        }
        if self.interval_secs < 10 {
            return Err(format!(
                "interval_secs ({}) must be >= 10",
                self.interval_secs
            ));
        }
        let max_grace = self.interval_secs / 3;
        if self.grace_secs > max_grace {
            return Err(format!(
                "grace_secs ({}) must be <= interval_secs / 3 ({})",
                self.grace_secs, max_grace
            ));
        }
        Ok(())
    }
}

/// Deterministic keyed-BLAKE3 port-hopping schedule.
#[derive(Debug, Clone)]
pub struct UdpHopSchedule {
    psk: [u8; 32],
    config: UdpHopConfig,
}

impl UdpHopSchedule {
    /// Construct a validated port-hopping schedule from a 32-byte PSK.
    pub fn new(psk: [u8; 32], config: UdpHopConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self { psk, config })
    }

    /// Derive a schedule bound to an existing `ObfConfig`'s `header_mask_key`.
    pub fn from_obf_config(obf: &ObfConfig, config: UdpHopConfig) -> Result<Self, String> {
        Self::new(obf.header_mask_key, config)
    }

    /// Access the validated configuration.
    pub fn config(&self) -> &UdpHopConfig {
        &self.config
    }

    /// Compute the epoch index for a Unix timestamp in seconds.
    pub fn epoch_at(&self, unix_secs: u64) -> u64 {
        unix_secs / self.config.interval_secs
    }

    /// Compute the deterministic UDP port for the given epoch.
    pub fn port_for_epoch(&self, epoch: u64) -> u16 {
        let mut msg = [0u8; DOMAIN_SEP.len() + 8];
        msg[..DOMAIN_SEP.len()].copy_from_slice(DOMAIN_SEP);
        msg[DOMAIN_SEP.len()..].copy_from_slice(&epoch.to_le_bytes());

        let digest = blake3::keyed_hash(&self.psk, &msg);
        let bytes = digest.as_bytes();
        let raw = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let span = (self.config.port_end as u64) - (self.config.port_start as u64) + 1;
        self.config.port_start + (raw % span) as u16
    }

    /// Return the single primary active port at `unix_secs`.
    pub fn active_port_at(&self, unix_secs: u64) -> u16 {
        self.port_for_epoch(self.epoch_at(unix_secs))
    }

    /// Return valid listening ports at `unix_secs`:
    /// `[current]` normally, or `[current, adjacent]` (deduplicated) when
    /// within `grace_secs` of an epoch boundary.
    pub fn valid_ports_at(&self, unix_secs: u64) -> Vec<u16> {
        let epoch = self.epoch_at(unix_secs);
        let current = self.port_for_epoch(epoch);
        let mut ports = vec![current];

        let grace = self.config.grace_secs;
        if grace == 0 {
            return ports;
        }

        let offset = unix_secs % self.config.interval_secs;
        if offset < grace && epoch > 0 {
            let prev = self.port_for_epoch(epoch - 1);
            if !ports.contains(&prev) {
                ports.push(prev);
            }
        }
        if self.config.interval_secs - offset <= grace {
            let next = self.port_for_epoch(epoch + 1);
            if !ports.contains(&next) {
                ports.push(next);
            }
        }
        ports
    }

    /// Return seconds remaining until the next epoch boundary.
    pub fn seconds_until_next_hop(&self, unix_secs: u64) -> u64 {
        self.config.interval_secs - (unix_secs % self.config.interval_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> UdpHopConfig {
        UdpHopConfig {
            port_start: 20_000,
            port_end: 29_999,
            interval_secs: 60,
            grace_secs: 5,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        assert!(sample_config().validate().is_ok());

        // port_start < 1024
        assert!(UdpHopConfig {
            port_start: 1023,
            ..sample_config()
        }
        .validate()
        .is_err());

        // port_start >= port_end
        assert!(UdpHopConfig {
            port_start: 25_000,
            port_end: 25_000,
            ..sample_config()
        }
        .validate()
        .is_err());
        assert!(UdpHopConfig {
            port_start: 30_000,
            port_end: 25_000,
            ..sample_config()
        }
        .validate()
        .is_err());

        // interval_secs < 10
        assert!(UdpHopConfig {
            interval_secs: 9,
            grace_secs: 0,
            ..sample_config()
        }
        .validate()
        .is_err());

        // grace_secs > interval_secs / 3
        assert!(UdpHopConfig {
            interval_secs: 30,
            grace_secs: 11,
            ..sample_config()
        }
        .validate()
        .is_err());

        // boundary allowed: grace_secs == interval_secs / 3
        assert!(UdpHopConfig {
            interval_secs: 30,
            grace_secs: 10,
            ..sample_config()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn determinism_and_cross_psk_independence() {
        let psk_a = [0x11u8; 32];
        let psk_b = [0x22u8; 32];
        let cfg = sample_config();

        let sched_a1 = UdpHopSchedule::new(psk_a, cfg).unwrap();
        let sched_a2 = UdpHopSchedule::new(psk_a, cfg).unwrap();
        let sched_b = UdpHopSchedule::new(psk_b, cfg).unwrap();

        let mut diffs = 0usize;
        for epoch in 0..64u64 {
            let p1 = sched_a1.port_for_epoch(epoch);
            let p2 = sched_a2.port_for_epoch(epoch);
            let pb = sched_b.port_for_epoch(epoch);

            assert_eq!(p1, p2, "same PSK must yield identical port for epoch {epoch}");
            assert!(
                (cfg.port_start..=cfg.port_end).contains(&p1),
                "port {p1} out of configured range"
            );
            assert!(
                (cfg.port_start..=cfg.port_end).contains(&pb),
                "port {pb} out of configured range"
            );
            if p1 != pb {
                diffs += 1;
            }
        }
        assert!(diffs > 50, "distinct PSKs must produce independent sequences");
    }

    #[test]
    fn port_range_bounds_with_tight_range() {
        let cfg = UdpHopConfig {
            port_start: 1024,
            port_end: 1025,
            interval_secs: 10,
            grace_secs: 1,
        };
        let sched = UdpHopSchedule::new([0xAAu8; 32], cfg).unwrap();
        for epoch in 0..100u64 {
            let port = sched.port_for_epoch(epoch);
            assert!(port == 1024 || port == 1025, "unexpected port {port}");
        }
    }

    #[test]
    fn grace_window_overlaps_at_epoch_boundaries() {
        let cfg = sample_config(); // interval=60, grace=5
        let sched = UdpHopSchedule::new([0x42u8; 32], cfg).unwrap();

        let e1 = 100u64;
        let base = e1 * cfg.interval_secs;
        let p_prev = sched.port_for_epoch(e1 - 1);
        let p_curr = sched.port_for_epoch(e1);
        let p_next = sched.port_for_epoch(e1 + 1);

        // Middle of epoch: only current port is valid.
        let mid = sched.valid_ports_at(base + 30);
        assert_eq!(mid, vec![p_curr]);
        assert_eq!(sched.active_port_at(base + 30), p_curr);
        assert_eq!(sched.seconds_until_next_hop(base + 30), 30);

        // Start of epoch within grace window: current + previous.
        let start = sched.valid_ports_at(base + 2);
        assert!(start.contains(&p_curr));
        assert!(start.contains(&p_prev));
        assert_eq!(sched.seconds_until_next_hop(base + 2), 58);

        // Just outside start grace window: only current.
        assert_eq!(sched.valid_ports_at(base + 5), vec![p_curr]);

        // End of epoch within grace window: current + next.
        let end = sched.valid_ports_at(base + 56);
        assert!(end.contains(&p_curr));
        assert!(end.contains(&p_next));
        assert_eq!(sched.seconds_until_next_hop(base + 56), 4);

        // Just before end grace window: only current.
        assert_eq!(sched.valid_ports_at(base + 54), vec![p_curr]);

        // Epoch 0 start must not underflow.
        let z = sched.valid_ports_at(0);
        assert_eq!(z, vec![sched.port_for_epoch(0)]);
        assert_eq!(sched.seconds_until_next_hop(0), 60);
    }
}
