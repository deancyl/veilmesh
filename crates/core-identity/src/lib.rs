pub mod invite;
pub mod ip;
pub mod keys;
pub mod policy;

pub use invite::{sign_invite, InviteUri};
pub use ip::{Ipv4Cidr, VirtualAddrs};
pub use keys::{verify_ed25519, NetworkId, NodeId, NodeKeyPair, RootKeyPair};
pub use policy::{
    DnsPolicy, ExitMode, ExitPolicy, NodeEntry, NodeRole, PolicyDocument, SignedPolicyDocument,
    SplitRouteRule, SubnetRouteRule,
};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("invalid hex string")]
    InvalidHex,
    #[error("invalid key length, expected 32 bytes")]
    InvalidKeyLength,
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    #[error("policy network_id does not match root public key")]
    NetworkMismatch,
    #[error("stale policy epoch {got} (must be > {min_exclusive})")]
    StaleEpoch { got: u64, min_exclusive: u64 },
    #[error("invite expired at {expiry_sec} (now {now_sec})")]
    InviteExpired { expiry_sec: u64, now_sec: u64 },
    #[error("invalid invite URI: {0}")]
    InvalidInviteUri(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_dual_stack_ip_bounds_and_stability() {
        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        let node = NodeKeyPair::generate();
        let a1 = VirtualAddrs::derive(&net_id, &node.node_id());
        let a2 = VirtualAddrs::derive(&net_id, &node.node_id());
        assert_eq!(a1, a2);

        let octets = a1.ipv4.octets();
        assert_eq!(octets[0], 100);
        assert!((64..=127).contains(&octets[1]));
        assert!((1..=254).contains(&octets[3]));

        let v6 = a1.ipv6.octets();
        assert_eq!(v6[0], 0xFD);
        assert_eq!(&v6[1..6], &net_id.as_bytes()[0..5]);

        // Different node yields different addresses with overwhelming probability.
        let other = NodeKeyPair::generate();
        let b = VirtualAddrs::derive(&net_id, &other.node_id());
        assert_ne!(a1.ipv4, b.ipv4);
        assert_ne!(a1.ipv6, b.ipv6);
    }

    #[test]
    fn deterministic_dual_stack_ip_in_custom_cidr() {
        let cidr = Ipv4Cidr::parse_cidr("10.196.42.9/16").expect("parse cidr");
        assert_eq!(cidr, Ipv4Cidr::VEILMESH_DEFAULT);
        assert_eq!(cidr.to_string_repr(), "10.196.0.0/16");
        assert_eq!(cidr.to_string(), "10.196.0.0/16");

        assert!(Ipv4Cidr::parse_cidr("10.0.0.0/7").is_err());
        assert!(Ipv4Cidr::parse_cidr("10.0.0.0/25").is_err());
        assert!(Ipv4Cidr::parse_cidr("10.196.0.0").is_err());

        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        for _ in 0..32 {
            let node = NodeKeyPair::generate();
            let a1 = VirtualAddrs::derive_in_cidr(&net_id, &node.node_id(), cidr);
            let a2 = VirtualAddrs::derive_in_cidr(&net_id, &node.node_id(), cidr);
            assert_eq!(a1, a2);
            assert!(cidr.contains(a1.ipv4));
            assert!(!Ipv4Cidr::CGNAT.contains(a1.ipv4));
            let octets = a1.ipv4.octets();
            assert_eq!(octets[0], 10);
            assert_eq!(octets[1], 196);
            assert!((1..=254).contains(&octets[3]));
        }
    }

    #[test]
    fn policy_sign_verify_tamper_rollback_and_revocation() {
        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        let openwrt = NodeKeyPair::generate();
        let phone = NodeKeyPair::generate();

        let mut doc = PolicyDocument::new(net_id, 1, 1_700_000_000);
        doc.nodes.push(NodeEntry {
            node_id: openwrt.node_id(),
            x25519_pub: openwrt.x25519_public(),
            name: "openwrt-home".into(),
            roles: vec![NodeRole::ExitNode, NodeRole::Relay],
        });
        doc.nodes.push(NodeEntry {
            node_id: phone.node_id(),
            x25519_pub: phone.x25519_public(),
            name: "iphone".into(),
            roles: vec![NodeRole::Client],
        });
        doc.exit_policy.default_exit_node = Some(openwrt.node_id());
        doc.exit_policy.exit_mode = ExitMode::OpenwrtPassthrough;

        let signed = doc.sign(&root).expect("sign policy");
        assert!(signed.verify(&root.public_key(), 0).is_ok());
        assert_eq!(
            signed.document.exit_policy.resolve_exit_for(&phone.node_id()),
            Some(openwrt.node_id())
        );

        // Epoch rollback must be rejected.
        assert!(matches!(
            signed.verify(&root.public_key(), 1),
            Err(IdentityError::StaleEpoch {
                got: 1,
                min_exclusive: 1
            })
        ));

        // Tampered payload must fail signature verification.
        let mut tampered = signed.clone();
        tampered.document.epoch = 2;
        assert!(matches!(
            tampered.verify(&root.public_key(), 1),
            Err(IdentityError::InvalidSignature)
        ));

        // Wrong root key must fail network mismatch.
        let wrong_root = RootKeyPair::generate();
        assert!(matches!(
            signed.verify(&wrong_root.public_key(), 0),
            Err(IdentityError::NetworkMismatch)
        ));

        // Revocation must deny authorization.
        assert!(doc.is_node_authorized(&phone.node_id()));
        doc.revoked_nodes.insert(phone.node_id().to_hex());
        assert!(!doc.is_node_authorized(&phone.node_id()));
        assert!(doc.find_node(&phone.node_id()).is_none());
    }

    #[test]
    fn policy_subnet_and_split_rules_backwards_compat_and_signing() {
        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        let openwrt = NodeKeyPair::generate();

        // Legacy JSON without subnet_routes / split_rules must deserialize cleanly.
        let legacy_json = serde_json::json!({
            "network_id": net_id.to_hex(),
            "epoch": 1,
            "issued_at": 1_700_000_000u64,
            "nodes": [],
            "revoked_nodes": [],
            "exit_policy": {
                "default_exit_node": null,
                "per_node_exit": {},
                "exit_mode": "openwrt_passthrough"
            },
            "dns_policy": {
                "upstream_dns": null,
                "follow_exit_dns": false
            }
        });
        let legacy_doc: PolicyDocument =
            serde_json::from_value(legacy_json).expect("legacy policy JSON must deserialize");
        assert!(legacy_doc.subnet_routes.is_empty());
        assert!(legacy_doc.split_rules.is_empty());

        // Round-trip canonical JSON signing with populated subnet_routes and split_rules.
        let mut doc = PolicyDocument::new(net_id, 2, 1_700_000_010);
        doc.subnet_routes.push(SubnetRouteRule {
            cidr: "192.168.10.0/24".into(),
            via_node_id: openwrt.node_id(),
            comment: Some("home-lan".into()),
        });
        doc.split_rules.push(SplitRouteRule {
            match_type: "domain_suffix".into(),
            pattern: "example.com".into(),
            action: "stealth_outbound".into(),
            priority: 100,
        });

        let signed = doc.sign(&root).expect("sign policy with routes");
        let wire = serde_json::to_vec(&signed).expect("serialize signed policy");
        let decoded: SignedPolicyDocument =
            serde_json::from_slice(&wire).expect("deserialize signed policy");
        assert_eq!(decoded.document.subnet_routes, doc.subnet_routes);
        assert_eq!(decoded.document.split_rules, doc.split_rules);
        assert!(decoded.verify(&root.public_key(), 1).is_ok());

        // Tampering with subnet_routes or split_rules must break signature verification.
        let mut tampered_subnet = decoded.clone();
        tampered_subnet.document.subnet_routes[0].cidr = "10.0.0.0/8".into();
        assert!(matches!(
            tampered_subnet.verify(&root.public_key(), 1),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_split = decoded.clone();
        tampered_split.document.split_rules[0].priority = 1;
        assert!(matches!(
            tampered_split.verify(&root.public_key(), 1),
            Err(IdentityError::InvalidSignature)
        ));
    }
}
