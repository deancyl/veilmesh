pub mod invite;
pub mod ip;
pub mod keys;
pub mod policy;

pub use invite::{sign_invite, InviteUri};
pub use ip::{Ipv4Cidr, VirtualAddrs};
pub use keys::{verify_ed25519, NetworkId, NodeId, NodeKeyPair, RootKeyPair, SubCaCert};
pub use policy::{
    DnsPolicy, ExitMode, ExitPolicy, GroupAclRule, NodeEntry, NodeRole, PolicyDocument,
    SignedPolicyDocument, SplitRouteRule, SubnetRouteRule,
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
    #[error("sub-CA certificate expired at {expires_at} (now {now_sec})")]
    SubCaExpired { expires_at: u64, now_sec: u64 },
    #[error("invalid sub-CA validity window: expires_at ({expires_at}) must be > issued_at ({issued_at})")]
    InvalidSubCaValidity { issued_at: u64, expires_at: u64 },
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

    #[test]
    fn sub_ca_sign_verify_expiry_and_tamper() {
        let root = RootKeyPair::generate();
        let wrong_root = RootKeyPair::generate();
        let sub_key = NodeKeyPair::generate();

        // Invalid validity window must be rejected on issue.
        assert!(matches!(
            root.issue_sub_ca("branch-bad", sub_key.ed25519_public(), 1000, 1000, vec!["office".into()]),
            Err(IdentityError::InvalidSubCaValidity {
                issued_at: 1000,
                expires_at: 1000
            })
        ));
        assert!(matches!(
            root.issue_sub_ca("branch-bad", sub_key.ed25519_public(), 2000, 1000, vec!["office".into()]),
            Err(IdentityError::InvalidSubCaValidity {
                issued_at: 2000,
                expires_at: 1000
            })
        ));

        let cert = root
            .issue_sub_ca(
                "sub-ca-branch-1",
                sub_key.ed25519_public(),
                1_700_000_000,
                1_700_003_600,
                vec!["branch".into(), "guest".into()],
            )
            .expect("issue sub-ca");

        assert!(cert.verify(&root.public_key(), 1_700_000_000).is_ok());
        assert!(cert.verify(&root.public_key(), 1_700_003_600).is_ok());

        // Expiry check (now_sec > expires_at).
        assert!(matches!(
            cert.verify(&root.public_key(), 1_700_003_601),
            Err(IdentityError::SubCaExpired {
                expires_at: 1_700_003_600,
                now_sec: 1_700_003_601
            })
        ));

        // Wrong root public key must fail verification.
        assert!(matches!(
            cert.verify(&wrong_root.public_key(), 1_700_000_100),
            Err(IdentityError::InvalidSignature)
        ));

        // Tampering any field must fail signature verification.
        let mut tampered_id = cert.clone();
        tampered_id.sub_ca_id = "sub-ca-evil".into();
        assert!(matches!(
            tampered_id.verify(&root.public_key(), 1_700_000_100),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_groups = cert.clone();
        tampered_groups.allowed_groups.push("admin".into());
        assert!(matches!(
            tampered_groups.verify(&root.public_key(), 1_700_000_100),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_expiry = cert.clone();
        tampered_expiry.expires_at += 100;
        assert!(matches!(
            tampered_expiry.verify(&root.public_key(), 1_700_000_100),
            Err(IdentityError::InvalidSignature)
        ));

        // Invalid validity window directly on deserialized/tampered cert.
        let mut invalid_window = cert.clone();
        invalid_window.issued_at = invalid_window.expires_at;
        assert!(matches!(
            invalid_window.verify(&root.public_key(), 1_700_000_100),
            Err(IdentityError::InvalidSubCaValidity { .. })
        ));
    }

    #[test]
    fn group_acl_priority_wildcard_ports_and_backward_compat_json() {
        let root = RootKeyPair::generate();
        let net_id = root.network_id();
        let guest = NodeKeyPair::generate();
        let nas = NodeKeyPair::generate();
        let admin = NodeKeyPair::generate();

        // Empty extension fields must be omitted from canonical JSON for digest compatibility.
        let empty_doc = PolicyDocument::new(net_id, 1, 1_700_000_000);
        let empty_json = String::from_utf8(empty_doc.canonical_bytes().expect("canonical bytes"))
            .expect("utf8");
        assert!(!empty_json.contains("node_groups"));
        assert!(!empty_json.contains("group_acls"));
        assert!(!empty_json.contains("revoked_sub_cas"));
        assert_eq!(empty_doc.evaluate_group_acl(&guest.node_id(), &nas.node_id(), 443), "allow");

        // Legacy JSON without new fields still deserializes cleanly.
        let decoded_empty: PolicyDocument =
            serde_json::from_str(&empty_json).expect("deserialize legacy");
        assert!(decoded_empty.node_groups.is_empty());
        assert!(decoded_empty.group_acls.is_empty());
        assert!(decoded_empty.revoked_sub_cas.is_empty());

        // Populate groups, ACL rules (intentionally unsorted), and revoked sub-CAs.
        let mut doc = PolicyDocument::new(net_id, 2, 1_700_000_010);
        doc.node_groups.insert(guest.node_id().to_hex(), vec!["guest".into()]);
        doc.node_groups.insert(nas.node_id().to_hex(), vec!["nas".into(), "home-lan".into()]);
        doc.node_groups.insert(admin.node_id().to_hex(), vec!["admin".into()]);
        doc.revoked_sub_cas.insert("sub-ca-old".into());
        doc.group_acls.push(GroupAclRule {
            name: "deny-guest-all-to-home".into(),
            src_group: "guest".into(),
            dst_group: "home-lan".into(),
            ports: vec![],
            action: "deny".into(),
            priority: 100,
        });
        doc.group_acls.push(GroupAclRule {
            name: "allow-guest-https-to-nas".into(),
            src_group: "guest".into(),
            dst_group: "nas".into(),
            ports: vec![443, 8443],
            action: "allow".into(),
            priority: 10,
        });
        doc.group_acls.push(GroupAclRule {
            name: "deny-wildcard-ssh".into(),
            src_group: "*".into(),
            dst_group: "*".into(),
            ports: vec![22],
            action: "deny".into(),
            priority: 50,
        });

        // Priority 10 allow overrides priority 100 deny for guest -> nas:443.
        assert_eq!(doc.evaluate_group_acl(&guest.node_id(), &nas.node_id(), 443), "allow");
        assert_eq!(doc.evaluate_group_acl(&guest.node_id(), &nas.node_id(), 8443), "allow");
        // Priority 50 wildcard deny blocks SSH for everyone.
        assert_eq!(doc.evaluate_group_acl(&guest.node_id(), &nas.node_id(), 22), "deny");
        assert_eq!(doc.evaluate_group_acl(&admin.node_id(), &nas.node_id(), 22), "deny");
        // Priority 100 deny blocks guest -> nas:80 (home-lan group).
        assert_eq!(doc.evaluate_group_acl(&guest.node_id(), &nas.node_id(), 80), "deny");
        // Unmatched admin -> nas:80 defaults to allow.
        assert_eq!(doc.evaluate_group_acl(&admin.node_id(), &nas.node_id(), 80), "allow");

        // Signed round-trip covers new fields.
        let signed = doc.sign(&root).expect("sign policy with group ACLs");
        let wire = serde_json::to_vec(&signed).expect("serialize");
        let decoded: SignedPolicyDocument = serde_json::from_slice(&wire).expect("deserialize");
        assert_eq!(decoded.document.node_groups, doc.node_groups);
        assert_eq!(decoded.document.group_acls, doc.group_acls);
        assert_eq!(decoded.document.revoked_sub_cas, doc.revoked_sub_cas);
        assert!(decoded.verify(&root.public_key(), 1).is_ok());

        let mut tampered_acl = decoded.clone();
        tampered_acl.document.group_acls[0].action = "allow".into();
        assert!(matches!(
            tampered_acl.verify(&root.public_key(), 1),
            Err(IdentityError::InvalidSignature)
        ));

        let mut tampered_revoked = decoded.clone();
        tampered_revoked.document.revoked_sub_cas.clear();
        assert!(matches!(
            tampered_revoked.verify(&root.public_key(), 1),
            Err(IdentityError::InvalidSignature)
        ));
    }
}
