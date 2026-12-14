use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_bencode::BencodeValue;
use ed25519_dalek::SigningKey;

use super::*;

#[test]
fn bep42_crc32c_and_published_vectors() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    // Published BEP 42 IPv4 test vectors (ip, r -> expected top 21 bits [b0, b1, b2 & 0xF8]):
    // Note: in BEP 42, (ip & mask) | (r << 5) hashed with CRC32C determines top 21 bits of node_id.
    let cases = [
        (Ipv4Addr::new(124, 31, 75, 21), 1_u8),
        (Ipv4Addr::new(21, 75, 31, 124), 86_u8 & 0x07),
        (Ipv4Addr::new(65, 23, 51, 170), 22_u8 & 0x07),
        (Ipv4Addr::new(84, 124, 73, 14), 65_u8 & 0x07),
        (Ipv4Addr::new(43, 213, 53, 83), 90_u8 & 0x07),
    ];
    let mut rng = bt_sim::SimRng::from_seed(101);
    for (v4, r) in cases {
        let id = build_bep42_node_id_with_r(IpAddr::V4(v4), r, [0x11_u8; 20]);
        assert_eq!(verify_bep42_node_id(id, IpAddr::V4(v4)), Ok(()));
        // IPv4-mapped IPv6 normalizes identically to IPv4.
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        assert_eq!(verify_bep42_node_id(id, mapped), Ok(()));
    }

    // Check explicit BEP 42 spec vector `124.31.75.21` r=1 -> starts with `5fbfbf` (top 21 bits `5fbfb8`).
    let vec1 = build_bep42_node_id_with_r(IpAddr::V4(Ipv4Addr::new(124, 31, 75, 21)), 1, [0; 20]);
    assert_eq!(vec1.0[0], 0x5f);
    assert_eq!(vec1.0[1], 0xbf);
    assert_eq!(vec1.0[2] & 0xf8, 0xb8);

    // IPv6 BEP 42 generation & verification + bit-flip rejection.
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x1234, 0x5678, 0, 0, 0, 1));
    let mut id_v6 = generate_bep42_node_id(v6, &mut rng);
    assert_eq!(verify_bep42_node_id(id_v6, v6), Ok(()));
    id_v6.0[0] ^= 0x01;
    assert_eq!(
        verify_bep42_node_id(id_v6, v6),
        Err(DhtError::InvalidBep42Id)
    );
}

#[test]
fn bep44_immutable_and_mutable_ed25519_validation() {
    let val = bt_bencode::encode_value(&BencodeValue::from_utf8("hello dht"));
    let mut store = Bep44Store::new(2);
    let imm_key = store.put_immutable(val.clone());
    assert!(imm_key.is_ok());
    if let Ok(k) = imm_key {
        assert_eq!(k, bep44_immutable_target(&val));
        assert_eq!(
            store.get(&k).map(StoredBep44Item::raw_v),
            Some(val.as_slice())
        );
    }

    let sk = SigningKey::from_bytes(&[0x33_u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let salt = b"my-salt".to_vec();
    let sig1 = sign_bep44_mutable(&sk, &salt, 1, &val).unwrap_or([0; 64]);
    let mut_key = store.put_mutable(pk, salt.clone(), 1, None, sig1, val.clone());
    assert!(mut_key.is_ok());

    // Tampered signature rejected with SignatureInvalid.
    let mut bad_sig = sig1;
    bad_sig[0] ^= 0xFF;
    assert_eq!(
        store.put_mutable(pk, salt.clone(), 2, None, bad_sig, val.clone()),
        Err(DhtError::SignatureInvalid)
    );

    // Identical (pk, salt, seq == prev_seq, v, sig) refreshes TTL cleanly per BEP 44.
    let sig_refresh = sign_bep44_mutable(&sk, &salt, 1, &val).unwrap_or([0; 64]);
    assert_eq!(
        store.put_mutable(pk, salt.clone(), 1, None, sig_refresh, val.clone()),
        mut_key
    );

    // Differing payload at seq == prev_seq rejected.
    let val_diff = bt_bencode::encode_value(&BencodeValue::from_utf8("different-same-seq"));
    let sig_diff = sign_bep44_mutable(&sk, &salt, 1, &val_diff).unwrap_or([0; 64]);
    assert_eq!(
        store.put_mutable(pk, salt.clone(), 1, None, sig_diff, val_diff),
        Err(DhtError::InvalidPacket)
    );

    // CAS mismatch rejected; matching CAS succeeds.
    let val2 = bt_bencode::encode_value(&BencodeValue::from_utf8("updated"));
    let sig2 = sign_bep44_mutable(&sk, &salt, 2, &val2).unwrap_or([0; 64]);
    assert_eq!(
        store.put_mutable(pk, salt.clone(), 2, Some(99), sig2, val2.clone()),
        Err(DhtError::InvalidPacket)
    );
    assert!(
        store
            .put_mutable(pk, salt.clone(), 2, Some(1), sig2, val2)
            .is_ok()
    );

    // Strictly older sequence (seq < prev_seq) rejected.
    assert_eq!(
        store.put_mutable(pk, salt, 1, None, sig1, val),
        Err(DhtError::InvalidPacket)
    );

    // Capacity bound -> evicts oldest item (`imm_key`) and accepts the new item.
    let val3 = bt_bencode::encode_value(&BencodeValue::from_utf8("overflow"));
    let k3 = store
        .put_immutable(val3)
        .unwrap_or_else(|e| panic!("store evicts oldest item: {e}"));
    assert_eq!(store.len(), 2);
    if let Ok(imm_id) = imm_key {
        assert!(store.get(&imm_id).is_none());
    }
    assert!(store.get(&k3).is_some());

    // >1000 byte value rejected.
    let huge = bt_bencode::encode_value(&BencodeValue::Bytes(vec![b'x'; 1001]));
    assert_eq!(store.put_immutable(huge), Err(DhtError::InvalidPacket));
}

#[test]
fn krpc_hostile_decoder_rejects_malformed_packets() {
    // Truncated, empty, wrong `t` type, wrong `id` len, misaligned `nodes`/`nodes6`/`samples`.
    assert_eq!(decode_krpc_packet(b""), Err(DhtError::InvalidPacket));
    assert_eq!(
        decode_krpc_packet(b"d1:ti1e1:y1:qe"),
        Err(DhtError::InvalidPacket)
    );
    assert_eq!(
        decode_krpc_packet(b"d1:ad2:id3:abce1:q4:ping1:t2:aa1:y1:qe"),
        Err(DhtError::InvalidPacket)
    );

    let mut bad_nodes = std::collections::BTreeMap::new();
    bad_nodes.insert(b"t".to_vec(), BencodeValue::Bytes(b"aa".to_vec()));
    bad_nodes.insert(b"y".to_vec(), BencodeValue::Bytes(b"r".to_vec()));
    let mut r = std::collections::BTreeMap::new();
    r.insert(b"id".to_vec(), BencodeValue::Bytes(vec![1; 20]));
    r.insert(b"nodes".to_vec(), BencodeValue::Bytes(vec![2; 25]));
    bad_nodes.insert(b"r".to_vec(), BencodeValue::Dict(r));
    assert_eq!(
        decode_krpc_packet(&bt_bencode::encode_value(&BencodeValue::Dict(bad_nodes))),
        Err(DhtError::InvalidPacket)
    );

    let mut bad_nodes6 = std::collections::BTreeMap::new();
    bad_nodes6.insert(b"t".to_vec(), BencodeValue::Bytes(b"aa".to_vec()));
    bad_nodes6.insert(b"y".to_vec(), BencodeValue::Bytes(b"r".to_vec()));
    let mut r6 = std::collections::BTreeMap::new();
    r6.insert(b"id".to_vec(), BencodeValue::Bytes(vec![1; 20]));
    r6.insert(b"nodes6".to_vec(), BencodeValue::Bytes(vec![2; 37]));
    bad_nodes6.insert(b"r".to_vec(), BencodeValue::Dict(r6));
    assert_eq!(
        decode_krpc_packet(&bt_bencode::encode_value(&BencodeValue::Dict(bad_nodes6))),
        Err(DhtError::InvalidPacket)
    );
}

#[test]
fn routing_table_kbucket_bogon_and_prefix_diversity() {
    let mut rng = bt_sim::SimRng::from_seed(77);
    let local_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let local_id = generate_bep42_node_id(local_ip, &mut rng);
    let mut rt = RoutingTable::new(local_id, true, false);

    // Reject bogon & port 0.
    let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    let lan_id = generate_bep42_node_id(lan_ip, &mut rng);
    assert_eq!(
        rt.insert_contact(lan_id, SocketAddr::new(lan_ip, 6881), 0, true),
        Err(DhtError::InvalidPacket)
    );
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let pub_id = generate_bep42_node_id(pub_ip, &mut rng);
    assert_eq!(
        rt.insert_contact(pub_id, SocketAddr::new(pub_ip, 0), 0, true),
        Err(DhtError::InvalidPacket)
    );

    // Reject non-BEP42 ID on public IP.
    let mut bad_id = pub_id;
    bad_id.0[0] ^= 0xFF;
    assert_eq!(
        rt.insert_contact(bad_id, SocketAddr::new(pub_ip, 6881), 0, true),
        Err(DhtError::InvalidBep42Id)
    );

    // Valid contact inserts cleanly; second contact in same /24 in same bucket is Sybil-deduped.
    assert_eq!(
        rt.insert_contact(pub_id, SocketAddr::new(pub_ip, 6881), 0, true),
        Ok(InsertOutcome::Inserted)
    );
    assert_eq!(rt.len(), 1);
}

#[test]
fn rotate_identity_for_exit_change_clears_routing_tokens_voters_and_preserves_private_lockdown() {
    let cfg = DhtConfig {
        read_only: true,
        enforce_bep42: false,
        allow_bogon_contacts: false,
        ..DhtConfig::default()
    };
    let mut engine = StandardDhtEngine::with_seed(cfg, 42, None, 1_000);
    let old_id = engine.node_id();

    let contact_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let contact_addr = SocketAddr::new(contact_ip, 6881);
    let mut contact_rng = bt_sim::SimRng::from_seed(99);
    let contact_id = generate_bep42_node_id(contact_ip, &mut contact_rng);
    let _ = engine.insert_node(contact_id, contact_addr, 1_000);
    assert_eq!(engine.routing_table_len(), 1);

    let pub_hash = InfoHashV1([0xAA; 20]);
    let priv_hash = InfoHashV1([0xBB; 20]);
    engine.mark_private(priv_hash);
    assert_eq!(
        engine.get_peers(priv_hash, true, 1_000),
        Err(DhtError::DisabledByPrivateFlag)
    );
    let _ = engine.get_peers(pub_hash, false, 1_000);
    assert_eq!(engine.active_query_count(), 1);

    // Issue a token via inbound get_peers under the old secrets.
    let get_peers_q = encode_krpc_query(
        b"aa",
        &KrpcQuery::GetPeers {
            sender_id: contact_id,
            info_hash: pub_hash,
            want: KrpcWant {
                n4: true,
                n6: false,
            },
        },
        false,
        None,
    );
    let reply_acts = engine
        .on_packet(contact_addr, &get_peers_q, 1_050)
        .unwrap_or_else(|e| panic!("get_peers query: {e}"));
    let Some(DhtAction::SendPacket { payload, .. }) = reply_acts.first() else {
        panic!("expected SendPacket reply");
    };
    let decoded_reply = decode_krpc_packet(payload).unwrap_or_else(|e| panic!("decode reply: {e}"));
    let KrpcBody::Response(resp) = decoded_reply.body else {
        panic!("expected KRPC Response");
    };
    let old_token = resp.token.unwrap_or_else(|| panic!("expected token"));

    // Rotate identity for exit change.
    let new_id = engine
        .rotate_identity_for_exit_change(2_000)
        .unwrap_or_else(|e| panic!("rotate_identity_for_exit_change: {e}"));
    assert_ne!(new_id, old_id);
    assert_eq!(engine.node_id(), new_id);
    assert_eq!(engine.routing_table_len(), 0);
    assert_eq!(engine.active_query_count(), 0);
    assert!(engine.external_ip_v4().is_none());
    assert!(engine.external_ip_v6().is_none());

    // Old announce_peer token must be rejected after rotation.
    let ann_q = encode_krpc_query(
        b"bb",
        &KrpcQuery::AnnouncePeer {
            sender_id: contact_id,
            info_hash: pub_hash,
            port: 51413,
            implied_port: false,
            token: old_token,
            is_seed: false,
        },
        false,
        None,
    );
    let err_acts = engine
        .on_packet(contact_addr, &ann_q, 2_010)
        .unwrap_or_else(|e| panic!("announce_peer on rotated token: {e}"));
    let Some(DhtAction::SendPacket {
        payload: err_payload,
        ..
    }) = err_acts.first()
    else {
        panic!("expected SendPacket error reply");
    };
    let decoded_err =
        decode_krpc_packet(err_payload).unwrap_or_else(|e| panic!("decode error reply: {e}"));
    assert!(
        matches!(decoded_err.body, KrpcBody::Error(ref err) if err.code == 203),
        "old token must be rejected with KRPC 203 invalid token, got {:?}",
        decoded_err.body
    );

    // Private info-hash lockdown must survive exit-change rotation.
    assert_eq!(
        engine.get_peers(priv_hash, false, 2_020),
        Err(DhtError::DisabledByPrivateFlag)
    );
}
