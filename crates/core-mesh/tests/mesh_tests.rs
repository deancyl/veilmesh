use std::collections::BTreeSet;
use std::net::IpAddr;

use core_identity::{
    ExitMode, ExitPolicy, IdentityError, NodeEntry, NodeKeyPair, NodeRole, PolicyDocument,
    RootKeyPair,
};
use core_mesh::{
    ExitResolver, LinkMetrics, MeshError, MeshRouter, NodeClass, PolicySyncState, SubnetPrefix,
};

fn make_entry(kp: &NodeKeyPair, name: &str, roles: Vec<NodeRole>) -> NodeEntry {
    NodeEntry {
        node_id: kp.node_id(),
        x25519_pub: kp.x25519_public(),
        name: name.into(),
        roles,
    }
}

#[test]
fn gossip_policy_sync_epoch_rollback_and_revocation() {
    let root = RootKeyPair::generate();
    let net_id = root.network_id();
    let openwrt = NodeKeyPair::generate();
    let phone = NodeKeyPair::generate();
    let laptop = NodeKeyPair::generate();

    let mut state = PolicySyncState::new(root.public_key());
    assert_eq!(state.local_epoch(), 0);
    assert!(state.produce_envelope(openwrt.node_id()).is_none());

    // Epoch 1: authorize openwrt + phone
    let mut doc1 = PolicyDocument::new(net_id, 1, 1_700_000_001);
    doc1.nodes
        .push(make_entry(&openwrt, "openwrt", vec![NodeRole::ExitNode, NodeRole::Relay]));
    doc1.nodes
        .push(make_entry(&phone, "phone", vec![NodeRole::Client]));
    let signed1 = doc1.sign(&root).unwrap();

    let delta1 = state.apply_signed(signed1.clone()).expect("apply epoch 1");
    assert_eq!(delta1.from_epoch, 0);
    assert_eq!(delta1.to_epoch, 1);
    assert_eq!(delta1.added_nodes.len(), 2);
    assert!(state.is_node_authorized(&phone.node_id()));

    // Rollback / replay same epoch must fail
    let err = state.apply_signed(signed1.clone()).unwrap_err();
    assert!(matches!(
        err,
        MeshError::Identity(IdentityError::StaleEpoch {
            got: 1,
            min_exclusive: 1
        })
    ));

    // Tampered epoch 2 must fail signature verification
    let mut tampered = signed1.clone();
    tampered.document.epoch = 2;
    assert!(matches!(
        state.apply_signed(tampered),
        Err(MeshError::Identity(IdentityError::InvalidSignature))
    ));

    // Valid epoch 2: add laptop, revoke phone
    let mut doc2 = doc1.clone();
    doc2.epoch = 2;
    doc2.issued_at = 1_700_000_002;
    doc2.nodes
        .push(make_entry(&laptop, "laptop", vec![NodeRole::Client]));
    doc2.revoked_nodes.insert(phone.node_id().to_hex());
    let signed2 = doc2.sign(&root).unwrap();

    let delta2 = state.apply_signed(signed2).expect("apply epoch 2");
    assert_eq!(delta2.from_epoch, 1);
    assert_eq!(delta2.to_epoch, 2);
    assert_eq!(delta2.added_nodes, vec![laptop.node_id()]);
    assert_eq!(delta2.newly_revoked, vec![phone.node_id()]);
    assert!(state.is_node_revoked(&phone.node_id()));
    assert!(!state.is_node_authorized(&phone.node_id()));
    assert!(state.is_node_authorized(&laptop.node_id()));

    // Delta gossip envelope only emitted when peer epoch is older
    assert!(state.produce_delta_if_newer(2, openwrt.node_id()).is_none());
    let env = state
        .produce_delta_if_newer(1, openwrt.node_id())
        .expect("emit envelope for older peer");
    assert_eq!(env.epoch, 2);

    // Revoked sender envelope must be rejected even if validly signed
    let mut peer_state = PolicySyncState::from_signed(root.public_key(), signed1).unwrap();
    peer_state.apply_envelope(&env).expect("sync peer to epoch 2");
    assert_eq!(peer_state.local_epoch(), 2);

    let mut doc3 = doc2.clone();
    doc3.epoch = 3;
    let signed3 = doc3.sign(&root).unwrap();
    let bad_env = core_mesh::PolicyGossipEnvelope {
        network_id: net_id,
        epoch: 3,
        sender: phone.node_id(),
        signed_policy: signed3,
    };
    assert!(matches!(
        peer_state.apply_envelope(&bad_env),
        Err(MeshError::RevokedSender(_))
    ));
}

#[test]
fn dijkstra_domestic_multi_hop_relay_and_overseas_exclusion() {
    let a = NodeKeyPair::generate().node_id();
    let b = NodeKeyPair::generate().node_id();
    let openwrt_fast = NodeKeyPair::generate().node_id();
    let openwrt_slow = NodeKeyPair::generate().node_id();
    let overseas_vps = NodeKeyPair::generate().node_id();

    let mut router = MeshRouter::new(a);
    router.set_node_class(b, NodeClass::DomesticPeer);
    router.set_node_class(openwrt_fast, NodeClass::DomesticRelay);
    router.set_node_class(openwrt_slow, NodeClass::DomesticRelay);
    router.set_node_class(overseas_vps, NodeClass::OverseasRendezvous);

    // Fast domestic relay chain: A -> openwrt_fast (12ms) -> B (15ms)
    router.upsert_bidirectional_link(a, openwrt_fast, LinkMetrics::relay(12, 0));
    router.upsert_bidirectional_link(openwrt_fast, b, LinkMetrics::relay(15, 0));

    // Slower domestic relay chain: A -> openwrt_slow (40ms) -> B (40ms)
    router.upsert_bidirectional_link(a, openwrt_slow, LinkMetrics::relay(40, 0));
    router.upsert_bidirectional_link(openwrt_slow, b, LinkMetrics::relay(40, 0));

    // Even if overseas rendezvous appears "cheaper" (1ms), domestic traffic MUST NEVER use it.
    router.upsert_bidirectional_link(a, overseas_vps, LinkMetrics::relay(1, 0));
    router.upsert_bidirectional_link(overseas_vps, b, LinkMetrics::relay(1, 0));

    // Relay-to-relay cycle to verify cycle freedom
    router.upsert_bidirectional_link(openwrt_fast, openwrt_slow, LinkMetrics::relay(5, 0));

    let route = router
        .select_domestic_path(&b, true)
        .expect("must find domestic multi-hop relay path");
    assert!(route.via_relay);
    assert_eq!(route.next_hop, openwrt_fast);
    assert_eq!(route.path, vec![a, openwrt_fast, b]);
    assert_eq!(route.hops, 2);

    // If the fast relay is revoked, router automatically falls back to openwrt_slow, still never overseas.
    let mut revoked = BTreeSet::new();
    revoked.insert(openwrt_fast);
    router.set_revoked_nodes(revoked);

    let fallback = router
        .select_domestic_path(&b, true)
        .expect("must fall back to second domestic relay");
    assert_eq!(fallback.next_hop, openwrt_slow);
    assert_eq!(fallback.path, vec![a, openwrt_slow, b]);

    // If direct edge exists and is faster than relay, normal next_hop_for selects direct.
    router.upsert_bidirectional_link(a, b, LinkMetrics::direct(8));
    let direct = router.next_hop_for(&b).expect("direct path");
    assert!(!direct.via_relay);
    assert_eq!(direct.next_hop, b);
    assert_eq!(direct.hops, 1);

    // When direct hole-punching fails (e.g. dual symmetric NAT4), direct edge is skipped.
    let sym_fallback = router
        .select_domestic_path(&b, true)
        .expect("skip failed direct link");
    assert!(sym_fallback.via_relay);
    assert_eq!(sym_fallback.next_hop, openwrt_slow);
}

#[test]
fn exit_node_and_subnet_route_resolution() {
    let default_exit = NodeKeyPair::generate().node_id();
    let office_exit = NodeKeyPair::generate().node_id();
    let home_lan_gw = NodeKeyPair::generate().node_id();
    let phone = NodeKeyPair::generate().node_id();
    let laptop = NodeKeyPair::generate().node_id();

    let mut policy = ExitPolicy::default();
    policy.default_exit_node = Some(default_exit);
    policy
        .per_node_exit
        .insert(laptop.to_hex(), office_exit);
    policy.exit_mode = ExitMode::OpenwrtPassthrough;

    let mut resolver = ExitResolver::new(policy);
    resolver.add_subnet_route(SubnetPrefix::parse("192.168.0.0/16").unwrap(), default_exit);
    resolver.add_subnet_route(SubnetPrefix::parse("192.168.50.0/24").unwrap(), home_lan_gw);

    let revoked = BTreeSet::new();

    // Phone uses default exit
    let phone_exit = resolver.resolve_for_node(&phone).unwrap();
    assert_eq!(phone_exit.exit_node, default_exit);
    assert_eq!(phone_exit.mode, ExitMode::OpenwrtPassthrough);
    assert!(!phone_exit.is_per_node_override);

    // Laptop gets per-node override
    let laptop_exit = resolver.resolve_for_node(&laptop).unwrap();
    assert_eq!(laptop_exit.exit_node, office_exit);
    assert!(laptop_exit.is_per_node_override);

    // Longest-prefix-match subnet route beats /16 and default exit
    let home_ip: IpAddr = "192.168.50.12".parse().unwrap();
    let sub_exit = resolver
        .resolve_for_destination(&laptop, &home_ip, &revoked)
        .unwrap();
    assert_eq!(sub_exit.exit_node, home_lan_gw);
    assert_eq!(sub_exit.matched_subnet.unwrap().prefix_len, 24);

    // Public destination falls back to per-node override
    let pub_ip: IpAddr = "8.8.8.8".parse().unwrap();
    let pub_exit = resolver
        .resolve_for_destination(&laptop, &pub_ip, &revoked)
        .unwrap();
    assert_eq!(pub_exit.exit_node, office_exit);

    // Revoked exit node must not be returned
    let mut rev_set = BTreeSet::new();
    rev_set.insert(office_exit.to_hex());
    assert!(resolver
        .resolve_for_destination(&laptop, &pub_ip, &rev_set)
        .is_none());

    // BuiltinSplit mode propagates cleanly
    let mut split_policy = resolver.policy().clone();
    split_policy.exit_mode = ExitMode::BuiltinSplit;
    resolver.update_policy(split_policy);
    assert_eq!(
        resolver.resolve_for_node(&phone).unwrap().mode,
        ExitMode::BuiltinSplit
    );
}
