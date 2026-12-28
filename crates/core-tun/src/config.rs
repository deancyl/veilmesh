use std::net::{Ipv4Addr, Ipv6Addr};

use crate::TunError;

/// Default VeilMesh TUN MTU (safe overhead margin over 1500B Ethernet for ObfUDP/StealthTLS).
pub const DEFAULT_TUN_MTU: usize = 1420;
/// IPv4 minimum legal MTU (RFC 791).
pub const MIN_TUN_MTU: usize = 576;
/// Upper bound supporting jumbo frames.
pub const MAX_TUN_MTU: usize = 9000;
/// Default Linux `SO_MARK` ("VM" = 0x564D) used to avoid OpenWrt OpenClash/PassWall loops.
pub const DEFAULT_SO_MARK: u32 = 0x564D;

/// Cross-platform configuration for a dual-stack virtual TUN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub name: String,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv4_prefix: u8,
    pub ipv6: Option<Ipv6Addr>,
    pub ipv6_prefix: u8,
    pub mtu: usize,
    /// Socket fwmark applied to VeilMesh's own transport sockets on Linux/OpenWrt so
    /// OpenClash/PassWall/HomeProxy TPROXY/REDIRECT rules skip encrypted overlay packets.
    pub so_mark: Option<u32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "veilmesh0".to_string(),
            ipv4: Some(Ipv4Addr::new(100, 64, 0, 1)),
            ipv4_prefix: 10,
            ipv6: None,
            ipv6_prefix: 64,
            mtu: DEFAULT_TUN_MTU,
            so_mark: Some(DEFAULT_SO_MARK),
        }
    }
}

impl TunConfig {
    pub fn with_dual_stack(
        name: impl Into<String>,
        ipv4: Ipv4Addr,
        ipv4_prefix: u8,
        ipv6: Ipv6Addr,
        ipv6_prefix: u8,
    ) -> Self {
        Self {
            name: name.into(),
            ipv4: Some(ipv4),
            ipv4_prefix,
            ipv6: Some(ipv6),
            ipv6_prefix,
            mtu: DEFAULT_TUN_MTU,
            so_mark: Some(DEFAULT_SO_MARK),
        }
    }

    pub fn validate(&self) -> Result<(), TunError> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            return Err(TunError::InvalidConfig("interface name must not be empty".into()));
        }
        if trimmed.len() > 15 && cfg!(target_os = "linux") {
            return Err(TunError::InvalidConfig(format!(
                "Linux interface name '{trimmed}' exceeds IFNAMSIZ-1 (15 bytes)"
            )));
        }
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Err(TunError::InvalidConfig(
                "at least one IPv4 or IPv6 address must be configured".into(),
            ));
        }
        if self.ipv4.is_some() && (self.ipv4_prefix == 0 || self.ipv4_prefix > 32) {
            return Err(TunError::InvalidConfig(format!(
                "invalid IPv4 prefix length: /{}",
                self.ipv4_prefix
            )));
        }
        if self.ipv6.is_some() && (self.ipv6_prefix == 0 || self.ipv6_prefix > 128) {
            return Err(TunError::InvalidConfig(format!(
                "invalid IPv6 prefix length: /{}",
                self.ipv6_prefix
            )));
        }
        if !(MIN_TUN_MTU..=MAX_TUN_MTU).contains(&self.mtu) {
            return Err(TunError::InvalidConfig(format!(
                "MTU {} out of allowed range {}..={}",
                self.mtu, MIN_TUN_MTU, MAX_TUN_MTU
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_dual_stack_configs_validate() {
        let cfg = TunConfig::default();
        assert_eq!(cfg.so_mark, Some(0x564D));
        assert!(cfg.validate().is_ok());

        let dual = TunConfig::with_dual_stack(
            "vm0",
            Ipv4Addr::new(100, 64, 1, 2),
            10,
            "fd00:1234::2".parse().unwrap(),
            64,
        );
        assert!(dual.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_configs() {
        let mut cfg = TunConfig::default();
        cfg.name = "   ".into();
        assert!(cfg.validate().is_err());

        let mut cfg = TunConfig::default();
        cfg.ipv4 = None;
        cfg.ipv6 = None;
        assert!(cfg.validate().is_err());

        let mut cfg = TunConfig::default();
        cfg.ipv4_prefix = 33;
        assert!(cfg.validate().is_err());

        let mut cfg = TunConfig::default();
        cfg.mtu = 400;
        assert!(cfg.validate().is_err());

        let mut cfg = TunConfig::default();
        cfg.mtu = 9500;
        assert!(cfg.validate().is_err());
    }
}
