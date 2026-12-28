pub mod ip;
pub mod keys;
pub mod policy;

pub use ip::VirtualAddrs;
pub use keys::{verify_ed25519, NetworkId, NodeId, NodeKeyPair, RootKeyPair};
pub use policy::{
    DnsPolicy, ExitMode, ExitPolicy, NodeEntry, NodeRole, PolicyDocument, SignedPolicyDocument,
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
}
