//! Clean-room unit and `bt-sim` conformance tests for `bt-wire`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_metainfo::{InfoHashSet, InfoHashV1, InfoHashV2, PeerId, sha256};
use bt_sim::{
    Clock, DeterministicRng, LinkConfig, SendOutcome, SimClock, SimNetwork, SimProto, SimRng,
};
use sha1::{Digest as _, Sha1};

use super::*;

fn sample_info_hash(seed: u8) -> InfoHashV1 {
    let mut bytes = [0_u8; 20];
    for (idx, b) in bytes.iter_mut().enumerate() {
        *b = seed.wrapping_add(idx as u8);
    }
    InfoHashV1(bytes)
}

fn sample_peer_id(tag: u8) -> PeerId {
    let mut bytes = [0_u8; 20];
    for (idx, b) in bytes.iter_mut().enumerate() {
        *b = tag.wrapping_mul(13).wrapping_add(idx as u8);
    }
    PeerId(bytes)
}

fn setup_sim_pair(seed: u64) -> (SimClock, SimNetwork, SocketAddr, SocketAddr) {
    let clock = SimClock::new();
    let mut net = SimNetwork::new(seed);
    let ip_a = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let ip_b = IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4));
    net.add_interface("if_a", vec![ip_a]);
    net.add_interface("if_b", vec![ip_b]);
    let ep_a = SocketAddr::new(ip_a, 51413);
    let ep_b = SocketAddr::new(ip_b, 51414);
    assert!(net.bind_endpoint(ep_a, "if_a").is_ok());
    assert!(net.bind_endpoint(ep_b, "if_b").is_ok());
    net.set_default_link(LinkConfig::taildrop(10_000_000, 5_000, 4 * 1024 * 1024));
    (clock, net, ep_a, ep_b)
}

fn deliver_sim_bytes(
    clock: &SimClock,
    net: &mut SimNetwork,
    src: SocketAddr,
    dst: SocketAddr,
    bytes: Vec<u8>,
) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let outcome = net.send_packet(src, dst, SimProto::Tcp, bytes, clock.now_us());
    assert!(matches!(outcome, SendOutcome::Queued { .. }));
    let _ = net.run_until_idle(clock);
    let mut out = Vec::new();
    for pkt in net.drain_for(dst) {
        out.extend_from_slice(&pkt.payload);
    }
    out
}

#[test]
fn wire_01_mse_required_fail_closed_and_preferred_fallback_sim() {
    let (clock, mut net, ep_a, ep_b) = setup_sim_pair(101);
    let ih = sample_info_hash(0x11);
    let hs_a = PeerHandshake::new(ih, sample_peer_id(1))
        .with_fast(true)
        .with_extended(true);
    let hs_b = PeerHandshake::new(ih, sample_peer_id(2))
        .with_fast(true)
        .with_extended(true);

    // 1) MsePolicy::Required inbound rejects plaintext BT handshake immediately.
    let cfg_req = PeerWireSessionConfig {
        mse_policy: MsePolicy::Required,
        num_pieces: 16,
        piece_length: 16_384,
        total_length: 16 * 16_384,
        ..PeerWireSessionConfig::default()
    };
    let Ok(mut inbound_req) = PeerWireSession::new_inbound(
        ep_a.ip(),
        hs_b,
        &[ih],
        Some(ih),
        cfg_req.clone(),
        clock.now_ms(),
    ) else {
        panic!("new_inbound Required should succeed");
    };
    let cfg_dis = PeerWireSessionConfig {
        mse_policy: MsePolicy::Disabled,
        ..cfg_req.clone()
    };
    let Ok(mut outbound_plain) =
        PeerWireSession::new_outbound(ep_b.ip(), hs_a, cfg_dis.clone(), clock.now_ms())
    else {
        panic!("new_outbound Disabled should succeed");
    };
    let plain_bytes =
        deliver_sim_bytes(&clock, &mut net, ep_a, ep_b, outbound_plain.take_outbound());
    assert_eq!(
        inbound_req.on_bytes(&plain_bytes, clock.now_ms()),
        Err(WireError::MsePolicyRejected)
    );

    // 2) MsePolicy::Required outbound refuses plaintext handshake reply.
    let Ok(mut outbound_req) =
        PeerWireSession::new_outbound(ep_b.ip(), hs_a, cfg_req.clone(), clock.now_ms())
    else {
        panic!("new_outbound Required should succeed");
    };
    let _ = outbound_req.take_outbound();
    assert_eq!(
        outbound_req.on_bytes(&hs_b.to_bytes(), clock.now_ms()),
        Err(WireError::MsePolicyRejected)
    );

    // 3) MsePolicy::Required responder rejects crypto_provide = 0x01 (plaintext-only).
    let init_kp = DhKeyPair::from_seed_bytes([0x12_u8; 32]);
    let resp_kp = DhKeyPair::from_seed_bytes([0x34_u8; 32]);
    let Ok(mut resp_req) = MseResponder::with_params(
        MsePolicy::Required,
        &[ih],
        resp_kp.clone(),
        Vec::new(),
        Vec::new(),
    ) else {
        panic!("MseResponder Required should succeed");
    };
    let Ok(shared) = init_kp.compute_shared_secret(resp_kp.public_bytes()) else {
        panic!("valid DH shared secret");
    };
    let (key_a, _key_b) = mse_stream_keys(&shared, &ih);
    let mut enc = Arcfour::new(&key_a);
    enc.discard(MSE_RC4_DROP);
    let mut bogus_step3 = Vec::new();
    bogus_step3.extend_from_slice(&mse_req1_hash(&shared));
    bogus_step3.extend_from_slice(&xor_hash20(&mse_req2_hash(&ih), &mse_req3_hash(&shared)));
    let mut enc_body = Vec::new();
    enc_body.extend_from_slice(&MSE_VC);
    enc_body.extend_from_slice(&MSE_CRYPTO_PLAINTEXT.to_be_bytes());
    enc_body.extend_from_slice(&0_u16.to_be_bytes());
    enc_body.extend_from_slice(&0_u16.to_be_bytes());
    enc.apply(&mut enc_body);
    bogus_step3.extend_from_slice(&enc_body);

    assert_eq!(
        resp_req.feed_input(init_kp.public_bytes()),
        Ok(MseStepOutcome::Pending)
    );
    let _ = resp_req.take_outbound();
    assert_eq!(
        resp_req.feed_input(&bogus_step3),
        Err(WireError::MsePolicyRejected)
    );

    // 4) MsePolicy::Required initiator rejects crypto_select = 0x01 from dishonest responder.
    let Ok(mut init_req) = MseInitiator::with_params(
        MsePolicy::Required,
        ih,
        init_kp.clone(),
        Vec::new(),
        Vec::new(),
        hs_a.to_bytes().to_vec(),
    ) else {
        panic!("MseInitiator Required should succeed");
    };
    let _ = init_req.take_outbound();
    let (_ka, kb) = mse_stream_keys(&shared, &ih);
    let mut resp_enc = Arcfour::new(&kb);
    resp_enc.discard(MSE_RC4_DROP);
    let mut bogus_step4 = Vec::new();
    bogus_step4.extend_from_slice(resp_kp.public_bytes());
    let mut enc4 = Vec::new();
    enc4.extend_from_slice(&MSE_VC);
    enc4.extend_from_slice(&MSE_CRYPTO_PLAINTEXT.to_be_bytes());
    enc4.extend_from_slice(&0_u16.to_be_bytes());
    resp_enc.apply(&mut enc4);
    bogus_step4.extend_from_slice(&enc4);
    assert_eq!(
        init_req.feed_input(&bogus_step4),
        Err(WireError::MsePolicyRejected)
    );

    // 5) MsePolicy::Preferred accepts both plaintext fallback AND RC4 MSE over SimNetwork.
    let cfg_pref = PeerWireSessionConfig {
        mse_policy: MsePolicy::Preferred,
        ..cfg_req.clone()
    };
    let Ok(mut inbound_pref) =
        PeerWireSession::new_inbound(ep_a.ip(), hs_b, &[ih], Some(ih), cfg_pref.clone(), 0)
    else {
        panic!("new_inbound Preferred");
    };
    let Ok(mut outbound_plain2) = PeerWireSession::new_outbound(ep_b.ip(), hs_a, cfg_dis, 0) else {
        panic!("new_outbound Disabled");
    };
    let pkt1 = deliver_sim_bytes(
        &clock,
        &mut net,
        ep_a,
        ep_b,
        outbound_plain2.take_outbound(),
    );
    let Ok(evs) = inbound_pref.on_bytes(&pkt1, clock.now_ms()) else {
        panic!("Preferred must accept plaintext BT handshake");
    };
    assert_eq!(evs, vec![PeerWireEvent::HandshakeCompleted(hs_a)]);
    assert!(!inbound_pref.is_encrypted());

    // 6) Both Required: full MSE RC4 handshake + PRNG Piece transfer over SimNetwork.
    let Ok(mut peer_a) = PeerWireSession::new_outbound(ep_b.ip(), hs_a, cfg_req.clone(), 0) else {
        panic!("new_outbound Required");
    };
    let Ok(mut peer_b) = PeerWireSession::new_inbound(ep_a.ip(), hs_b, &[ih], Some(ih), cfg_req, 0)
    else {
        panic!("new_inbound Required");
    };

    for _ in 0..6 {
        let a_to_b = deliver_sim_bytes(&clock, &mut net, ep_a, ep_b, peer_a.take_outbound());
        if !a_to_b.is_empty() {
            assert!(peer_b.on_bytes(&a_to_b, clock.now_ms()).is_ok());
        }
        let b_to_a = deliver_sim_bytes(&clock, &mut net, ep_b, ep_a, peer_b.take_outbound());
        if !b_to_a.is_empty() {
            assert!(peer_a.on_bytes(&b_to_a, clock.now_ms()).is_ok());
        }
    }
    assert!(peer_a.is_handshake_complete() && peer_a.is_encrypted());
    assert!(peer_b.is_handshake_complete() && peer_b.is_encrypted());

    let mut prng_block = vec![0_u8; 16_384];
    SimRng::fill_pattern_at(9001, 0, &mut prng_block);
    let expected_digest = SimRng::fnv1a_64(&prng_block);
    assert!(
        peer_a
            .send_message(&PeerMessage::Piece {
                index: 3,
                begin: 0,
                data: prng_block,
            })
            .is_ok()
    );
    let cipher_wire = deliver_sim_bytes(&clock, &mut net, ep_a, ep_b, peer_a.take_outbound());
    let Ok(evs_b) = peer_b.on_bytes(&cipher_wire, clock.now_ms()) else {
        panic!("encrypted Piece decode failed");
    };
    assert_eq!(evs_b.len(), 1);
    if let Some(PeerWireEvent::Piece { index, begin, data }) = evs_b.first() {
        assert_eq!((*index, *begin), (3, 0));
        assert_eq!(SimRng::fnv1a_64(data), expected_digest);
    } else {
        panic!("expected Piece event");
    }
}

#[test]
fn wire_01_mse_five_step_pad_bounds_skey_demux_and_1byte_fragmentation() {
    let mut rng = SimRng::from_seed(0x5EED_0001);
    let mut catalog: Vec<InfoHashV1> = Vec::with_capacity(50);
    for i in 0_u8..50 {
        catalog.push(sample_info_hash(i));
    }
    let Some(&target_ih) = catalog.get(37) else {
        panic!("catalog index 37 exists");
    };

    for pad_len in [0_usize, 512_usize] {
        let mut pad_a = vec![0_u8; pad_len];
        let mut pad_b = vec![0_u8; pad_len];
        let mut pad_c = vec![0_u8; pad_len];
        let mut pad_d = vec![0_u8; pad_len];
        rng.fill_bytes(&mut pad_a);
        rng.fill_bytes(&mut pad_b);
        rng.fill_bytes(&mut pad_c);
        rng.fill_bytes(&mut pad_d);

        let mut ia_msg = Vec::new();
        let hs = PeerHandshake::new(target_ih, sample_peer_id(9))
            .with_fast(true)
            .with_extended(true);
        hs.encode(&mut ia_msg);
        let mut codec = StandardWireCodec::default();
        assert!(
            codec
                .encode(&PeerMessage::Bitfield(vec![0xFF, 0xF0]), &mut ia_msg)
                .is_ok()
        );

        let init_kp = DhKeyPair::from_seed_bytes([0x31_u8; 32]);
        let resp_kp = DhKeyPair::from_seed_bytes([0x67_u8; 32]);

        let Ok(mut init) = MseInitiator::with_params(
            MsePolicy::Required,
            target_ih,
            init_kp,
            pad_a,
            pad_c,
            ia_msg.clone(),
        ) else {
            panic!("MseInitiator with valid pads");
        };
        let Ok(mut resp) =
            MseResponder::with_params(MsePolicy::Required, &catalog, resp_kp, pad_b, pad_d)
        else {
            panic!("MseResponder with valid pads");
        };

        // Step 1 -> B (1 byte at a time!)
        let s1 = init.take_outbound();
        for b in s1 {
            assert_eq!(resp.feed_input(&[b]), Ok(MseStepOutcome::Pending));
        }

        // Step 2 -> A (1 byte at a time!)
        let s2 = resp.take_outbound();
        for b in s2 {
            assert_eq!(init.feed_input(&[b]), Ok(MseStepOutcome::Pending));
        }

        // Step 3 -> B (1 byte at a time!)
        let s3 = init.take_outbound();
        let mut resp_done = None;
        for b in s3 {
            match resp.feed_input(&[b]) {
                Ok(MseStepOutcome::Pending) => {}
                Ok(done @ MseStepOutcome::Completed { .. }) => {
                    resp_done = Some(done);
                }
                Err(e) => panic!("responder failed on step 3: {e}"),
            }
        }
        let Some(MseStepOutcome::Completed {
            matched_skey,
            mode: mut resp_mode,
            trailing_data,
        }) = resp_done
        else {
            panic!("responder must complete after step 3");
        };
        assert_eq!(matched_skey, Some(target_ih));
        assert_eq!(trailing_data, ia_msg);
        assert!(resp_mode.is_encrypted());

        // Step 4 -> A (1 byte at a time!)
        let s4 = resp.take_outbound();
        let mut init_done = None;
        for b in s4 {
            match init.feed_input(&[b]) {
                Ok(MseStepOutcome::Pending) => {}
                Ok(done @ MseStepOutcome::Completed { .. }) => {
                    init_done = Some(done);
                }
                Err(e) => panic!("initiator failed on step 4: {e}"),
            }
        }
        let Some(MseStepOutcome::Completed {
            mode: mut init_mode,
            trailing_data: init_tail,
            ..
        }) = init_done
        else {
            panic!("initiator must complete after step 4");
        };
        assert!(init_tail.is_empty());
        assert!(init_mode.is_encrypted());

        // Post-handshake encrypted roundtrip of PRNG bytes.
        let mut payload = vec![0_u8; 4096];
        rng.fill_bytes(&mut payload);
        let expected = payload.clone();
        init_mode.encrypt(&mut payload);
        assert_ne!(payload, expected);
        resp_mode.decrypt(&mut payload);
        assert_eq!(payload, expected);
    }

    // Reject PadA/PadB/PadC/PadD > 512 in builder AND on wire!
    let kp = DhKeyPair::from_seed_bytes([0x11_u8; 32]);
    assert_eq!(
        MseInitiator::with_params(
            MsePolicy::Required,
            target_ih,
            kp.clone(),
            vec![0_u8; 513],
            Vec::new(),
            Vec::new()
        )
        .err(),
        Some(WireError::MalformedHandshake)
    );
    assert_eq!(
        MseResponder::with_params(
            MsePolicy::Required,
            &[target_ih],
            kp.clone(),
            vec![0_u8; 513],
            Vec::new()
        )
        .err(),
        Some(WireError::MalformedHandshake)
    );

    // Wire PadA > 512 rejection (532 bytes without req1 after Ya).
    let Ok(mut resp_oversize) = MseResponder::with_params(
        MsePolicy::Required,
        &[target_ih],
        kp.clone(),
        Vec::new(),
        Vec::new(),
    ) else {
        panic!("valid responder");
    };
    let init_kp2 = DhKeyPair::from_seed_bytes([0x77_u8; 32]);
    let mut bad_step1 = Vec::from(init_kp2.public_bytes().as_slice());
    let mut junk = vec![0_u8; 532];
    rng.fill_bytes(&mut junk);
    bad_step1.extend_from_slice(&junk);
    assert_eq!(
        resp_oversize.feed_input(&bad_step1),
        Err(WireError::MalformedHandshake)
    );

    // Wire PadB > 512 rejection.
    let Ok(mut init_oversize) = MseInitiator::with_params(
        MsePolicy::Required,
        target_ih,
        init_kp2,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ) else {
        panic!("valid initiator");
    };
    let _ = init_oversize.take_outbound();
    let mut bad_step2 = Vec::from(kp.public_bytes().as_slice());
    bad_step2.extend_from_slice(&junk);
    assert_eq!(
        init_oversize.feed_input(&bad_step2),
        Err(WireError::MalformedHandshake)
    );
}

#[test]
fn wire_02_mse_dh_validation_and_rc4_scatter_barrier_roundtrip() {
    // Reject degenerate public keys: 0, 1, P - 1, P, > P.
    let zero_key = [0_u8; DH_KEY_LEN];
    let mut one_key = [0_u8; DH_KEY_LEN];
    if let Some(last) = one_key.last_mut() {
        *last = 1;
    }
    let mut p_minus_one = MSE_DH_PRIME;
    if let Some(last) = p_minus_one.last_mut() {
        *last = 0x62;
    }
    let p_key = MSE_DH_PRIME;
    let max_key = [0xFF_u8; DH_KEY_LEN];

    for bad in [&zero_key, &one_key, &p_minus_one, &p_key, &max_key] {
        assert_eq!(
            validate_peer_public_key(bad),
            Err(WireError::MalformedHandshake)
        );
    }

    assert_eq!(
        MSE_DH_PRIME.get(84..),
        Some(
            [
                0xA6, 0x3A, 0x36, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x05, 0x63
            ]
            .as_slice()
        )
    );

    // Accept valid boundary values: 2 and P - 2.
    let mut two_key = [0_u8; DH_KEY_LEN];
    if let Some(last) = two_key.last_mut() {
        *last = 2;
    }
    let mut p_minus_two = MSE_DH_PRIME;
    if let Some(last) = p_minus_two.last_mut() {
        *last = 0x61;
    }
    assert!(validate_peer_public_key(&two_key).is_ok());
    assert!(validate_peer_public_key(&p_minus_two).is_ok());

    // 128 deterministic DH exchanges + variable-size RC4 drop-1024 roundtrips.
    let mut rng = SimRng::from_seed(0xD4_0002);
    let ih = sample_info_hash(0x44);
    for round in 0_usize..128 {
        let mut seed_a = [0_u8; 32];
        let mut seed_b = [0_u8; 32];
        rng.fill_bytes(&mut seed_a);
        rng.fill_bytes(&mut seed_b);
        let kp_a = DhKeyPair::from_seed_bytes(seed_a);
        let kp_b = DhKeyPair::from_seed_bytes(seed_b);
        let Ok(s_a) = kp_a.compute_shared_secret(kp_b.public_bytes()) else {
            panic!("valid DH A->B");
        };
        let Ok(s_b) = kp_b.compute_shared_secret(kp_a.public_bytes()) else {
            panic!("valid DH B->A");
        };
        assert_eq!(s_a, s_b);
        assert_eq!(s_a.len(), DH_KEY_LEN);

        let (key_a, key_b) = mse_stream_keys(&s_a, &ih);
        let mut c_a = MseStreamCipher::from_keys(&key_a, &key_b);
        let mut c_b = MseStreamCipher::from_keys(&key_b, &key_a);

        let len = usize::try_from(rng.gen_range_u64(8192))
            .unwrap_or(64)
            .saturating_add(1);
        let mut msg = vec![0_u8; len];
        SimRng::fill_pattern_at(round as u64, 0, &mut msg);
        let orig = msg.clone();
        c_a.encrypt(&mut msg);
        if len >= 4 {
            assert_ne!(msg, orig);
        }
        c_b.decrypt(&mut msg);
        assert_eq!(msg, orig);
    }

    // Scatter-gather send-barrier precision test: 1000 x 17-byte PRNG chunks, barrier = 68 bytes.
    let mut enc = Arcfour::new(b"barrier-key-material");
    enc.discard(MSE_RC4_DROP);
    let mut dec = Arcfour::new(b"barrier-key-material");
    dec.discard(MSE_RC4_DROP);

    let mut bufs: Vec<Vec<u8>> = (0..1000)
        .map(|i| {
            let mut b = vec![0_u8; 17];
            SimRng::fill_pattern_at(777, (i as u64).saturating_mul(17), &mut b);
            b
        })
        .collect();
    let originals = bufs.clone();

    {
        let mut slices: Vec<&mut [u8]> = bufs.iter_mut().map(Vec::as_mut_slice).collect();
        enc.apply_with_barrier(&mut slices, 68);
    }

    let flat_after: Vec<u8> = bufs.iter().flat_map(|v| v.iter().copied()).collect();
    let flat_orig: Vec<u8> = originals.iter().flat_map(|v| v.iter().copied()).collect();

    // First 68 bytes MUST be encrypted and decrypt cleanly back to original.
    let Some(enc_head) = flat_after.get(..68) else {
        panic!("head exists");
    };
    let Some(orig_head) = flat_orig.get(..68) else {
        panic!("orig head exists");
    };
    assert_ne!(enc_head, orig_head);
    let mut dec_head = enc_head.to_vec();
    dec.apply(&mut dec_head);
    assert_eq!(dec_head.as_slice(), orig_head);

    // Remaining 16,932 bytes MUST remain untouched plaintext.
    assert_eq!(flat_after.get(68..), flat_orig.get(68..));
}

#[test]
fn wire_02_bep6_allowed_fast_and_reject_request_lifecycle_sim() {
    let ih = sample_info_hash(0x21);

    // /24 IPv4 mask & IPv4-mapped IPv6 normalization check.
    let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254));
    let ip3 = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 42).to_ipv6_mapped());
    let ip_other_net = IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1));

    let set1 = allowed_fast_set(ip1, &ih, 1000, 13);
    let set2 = allowed_fast_set(ip2, &ih, 1000, 13);
    let set3 = allowed_fast_set(ip3, &ih, 1000, 13);
    let set_other = allowed_fast_set(ip_other_net, &ih, 1000, 13);
    assert_eq!(set1.len(), 13);
    assert_eq!(set1, set2);
    assert_eq!(set1, set3);
    assert_ne!(set1, set_other);

    // All 51 bitfield fill states on 50-piece torrent with set_size = 13.
    let canonical_50 = allowed_fast_set(ip1, &ih, 50, 13);
    assert_eq!(canonical_50.len(), 13);
    let canonical_set: BTreeSet<u32> = canonical_50.iter().copied().collect();
    assert_eq!(canonical_set.len(), 13);
    for fill_count in 0_u32..=50 {
        let sent = allowed_fast_for_peer(ip1, &ih, 50, 13, |idx| idx < fill_count);
        let sent_unique: BTreeSet<u32> = sent.iter().copied().collect();
        assert_eq!(sent.len(), sent_unique.len());
        for &p in &sent {
            assert!(p < 50);
            assert!(p >= fill_count);
            assert!(canonical_set.contains(&p));
        }
    }

    // Coupon-collector CPU DoS bound: 50,000 pieces with allowed_fast_set_size = 49,999.
    let bounded = allowed_fast_set(ip1, &ih, 50_000, 49_999);
    assert!(bounded.len() < 50_000 / 80);
    assert!(!bounded.is_empty());

    // SimNetwork lifecycle: download ALLOWED_FAST while choked + immediate RejectRequest release.
    let (clock, mut net, ep_a, ep_b) = setup_sim_pair(202);
    let hs_a = PeerHandshake::new(ih, sample_peer_id(1))
        .with_fast(true)
        .with_extended(true);
    let hs_b = PeerHandshake::new(ih, sample_peer_id(2))
        .with_fast(true)
        .with_extended(true);
    let cfg = PeerWireSessionConfig {
        mse_policy: MsePolicy::Disabled,
        num_pieces: 100,
        piece_length: 16_384,
        total_length: 100 * 16_384,
        allowed_fast_set_size: 8,
        ..PeerWireSessionConfig::default()
    };

    let Ok(mut leecher) = PeerWireSession::new_outbound(ep_b.ip(), hs_a, cfg.clone(), 0) else {
        panic!("leecher session");
    };
    let Ok(mut seeder) = PeerWireSession::new_inbound(ep_a.ip(), hs_b, &[ih], Some(ih), cfg, 0)
    else {
        panic!("seeder session");
    };

    // Exchange BT handshakes.
    let a_to_b = deliver_sim_bytes(&clock, &mut net, ep_a, ep_b, leecher.take_outbound());
    assert!(seeder.on_bytes(&a_to_b, clock.now_ms()).is_ok());
    let b_to_a = deliver_sim_bytes(&clock, &mut net, ep_b, ep_a, seeder.take_outbound());
    assert!(leecher.on_bytes(&b_to_a, clock.now_ms()).is_ok());

    // Seeder sends HaveAll + Choke + AllowedFast set.
    assert!(seeder.send_message(&PeerMessage::HaveAll).is_ok());
    assert!(seeder.set_am_choking(true).is_ok());
    let Ok(granted) = seeder.send_allowed_fast_set() else {
        panic!("send_allowed_fast_set");
    };
    assert_eq!(granted.len(), 8);
    let b_to_a = deliver_sim_bytes(&clock, &mut net, ep_b, ep_a, seeder.take_outbound());
    let Ok(evs) = leecher.on_bytes(&b_to_a, clock.now_ms()) else {
        panic!("leecher processes fast extensions");
    };
    assert!(leecher.peer_choking());
    assert!(leecher.peer_bitfield().is_seed());
    assert!(evs.contains(&PeerWireEvent::Choke));

    let Some(&fast_piece_a) = granted.first() else {
        panic!("first allowed fast piece");
    };
    let Some(&fast_piece_b) = granted.get(1) else {
        panic!("second allowed fast piece");
    };
    let non_fast = (0_u32..100).find(|p| !granted.contains(p)).unwrap_or(99);

    // Choked peer cannot request non-allowed-fast piece, CAN request allowed-fast pieces!
    assert!(leecher.queue_request(non_fast, 0, 16_384).is_err());
    assert!(leecher.queue_request(fast_piece_a, 0, 16_384).is_ok());
    assert!(leecher.queue_request(fast_piece_b, 0, 16_384).is_ok());
    assert_eq!(leecher.pending_outbound_requests().len(), 2);

    // Seeder receives both requests while am_choking == true via_allowed_fast!
    let req_bytes = deliver_sim_bytes(&clock, &mut net, ep_a, ep_b, leecher.take_outbound());
    let Ok(req_evs) = seeder.on_bytes(&req_bytes, clock.now_ms()) else {
        panic!("seeder accepts allowed_fast requests while choked");
    };
    assert!(req_evs.contains(&PeerWireEvent::Request {
        index: fast_piece_a,
        begin: 0,
        length: 16_384,
        via_allowed_fast: true,
    }));

    // Seeder serves piece_a with PRNG payload and rejects piece_b via RejectRequest!
    let mut block_a = vec![0_u8; 16_384];
    SimRng::fill_pattern_at(4242, u64::from(fast_piece_a), &mut block_a);
    let expected_hash = SimRng::fnv1a_64(&block_a);
    assert!(
        seeder
            .send_message(&PeerMessage::Piece {
                index: fast_piece_a,
                begin: 0,
                data: block_a,
            })
            .is_ok()
    );
    assert!(
        seeder
            .send_message(&PeerMessage::RejectRequest {
                index: fast_piece_b,
                begin: 0,
                length: 16_384,
            })
            .is_ok()
    );

    let resp_bytes = deliver_sim_bytes(&clock, &mut net, ep_b, ep_a, seeder.take_outbound());
    let Ok(resp_evs) = leecher.on_bytes(&resp_bytes, clock.now_ms()) else {
        panic!("leecher processes piece & reject");
    };
    assert!(resp_evs.iter().any(|e| matches!(
        e,
        PeerWireEvent::Piece { index, begin: 0, data }
            if *index == fast_piece_a && SimRng::fnv1a_64(data) == expected_hash
    )));
    assert!(resp_evs.contains(&PeerWireEvent::RejectRequest {
        index: fast_piece_b,
        begin: 0,
        length: 16_384,
    }));
    // Both requests are immediately released from pending_outbound_requests!
    assert!(leecher.pending_outbound_requests().is_empty());
}

fn new_connected_plaintext_session(
    local_fast: bool,
    remote_fast: bool,
    num_pieces: u32,
    total_length: u64,
    remote_peer_id: PeerId,
) -> PeerWireSession {
    let ih = sample_info_hash(0x33);
    let local_hs = PeerHandshake::new(ih, sample_peer_id(1))
        .with_fast(local_fast)
        .with_extended(true);
    let remote_hs = PeerHandshake::new(ih, remote_peer_id)
        .with_fast(remote_fast)
        .with_extended(true);
    let cfg = PeerWireSessionConfig {
        mse_policy: MsePolicy::Disabled,
        num_pieces,
        piece_length: 16_384,
        total_length,
        ..PeerWireSessionConfig::default()
    };
    let Ok(mut s) = PeerWireSession::new_inbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        local_hs,
        &[ih],
        Some(ih),
        cfg,
        0,
    ) else {
        panic!("session creation");
    };
    assert!(s.on_bytes(&remote_hs.to_bytes(), 0).is_ok());
    s
}

#[test]
fn wire_03_bep3_bep6_protocol_violation_disconnect_matrix() {
    let mut codec = StandardWireCodec::default();

    // (a) BEP 6 messages without 0x04 reserved bit MUST fail cleanly.
    for msg in [
        PeerMessage::HaveAll,
        PeerMessage::HaveNone,
        PeerMessage::SuggestPiece(0),
        PeerMessage::AllowedFast(0),
        PeerMessage::RejectRequest {
            index: 0,
            begin: 0,
            length: 16_384,
        },
    ] {
        let mut s =
            new_connected_plaintext_session(true, false, 10, 10 * 16_384, sample_peer_id(2));
        let mut wire = Vec::new();
        assert!(codec.encode(&msg, &mut wire).is_ok());
        assert!(matches!(
            s.on_bytes(&wire, 10),
            Err(WireError::ProtocolViolation(_))
        ));
    }

    // (b) BITFIELD with non-zero trailing spare bits OR wrong byte length.
    {
        let mut s = new_connected_plaintext_session(true, true, 10, 10 * 16_384, sample_peer_id(2));
        let mut wire = Vec::new();
        // 10 pieces -> 2 bytes; bottom 6 bits of byte 1 are spare; 0x01 sets spare bit!
        assert!(
            codec
                .encode(&PeerMessage::Bitfield(vec![0xFF, 0xC1]), &mut wire)
                .is_ok()
        );
        assert_eq!(s.on_bytes(&wire, 10), Err(WireError::InvalidBitfield));

        let mut s_wrong_len =
            new_connected_plaintext_session(true, true, 10, 10 * 16_384, sample_peer_id(2));
        let mut wire_wrong = Vec::new();
        assert!(
            codec
                .encode(
                    &PeerMessage::Bitfield(vec![0xFF, 0xC0, 0x00]),
                    &mut wire_wrong
                )
                .is_ok()
        );
        assert_eq!(
            s_wrong_len.on_bytes(&wire_wrong, 10),
            Err(WireError::InvalidBitfield)
        );
    }

    // (c) HAVE_ALL after BITFIELD MUST disconnect.
    {
        let mut s = new_connected_plaintext_session(true, true, 10, 10 * 16_384, sample_peer_id(2));
        let mut wire = Vec::new();
        assert!(
            codec
                .encode(&PeerMessage::Bitfield(vec![0xFF, 0xC0]), &mut wire)
                .is_ok()
        );
        assert!(s.on_bytes(&wire, 10).is_ok());
        wire.clear();
        assert!(codec.encode(&PeerMessage::HaveAll, &mut wire).is_ok());
        assert!(matches!(
            s.on_bytes(&wire, 20),
            Err(WireError::ProtocolViolation(_))
        ));
    }

    // (d) REQUEST with length=0, length=1 MiB, out-of-bounds offset/piece.
    for bad_req in [
        PeerMessage::Request {
            index: 0,
            begin: 0,
            length: 0,
        },
        PeerMessage::Request {
            index: 0,
            begin: 0,
            length: 1024 * 1024,
        },
        PeerMessage::Request {
            index: 9,
            begin: 10_000,
            length: 1000, // last piece is only 1000 bytes!
        },
        PeerMessage::Request {
            index: 10,
            begin: 0,
            length: 512,
        },
    ] {
        let mut s =
            new_connected_plaintext_session(true, true, 10, 9 * 16_384 + 1000, sample_peer_id(2));
        let mut wire = Vec::new();
        assert!(codec.encode(&bad_req, &mut wire).is_ok());
        assert!(matches!(
            s.on_bytes(&wire, 10),
            Err(WireError::ProtocolViolation(_))
        ));
    }

    // (e) Frame length prefix 0x7FFFFFFF rejected on just 4 bytes BEFORE allocation!
    {
        let mut s = new_connected_plaintext_session(true, true, 10, 10 * 16_384, sample_peer_id(2));
        assert_eq!(
            s.on_bytes(&0x7FFF_FFFF_u32.to_be_bytes(), 10),
            Err(WireError::FrameTooLarge(0x7FFF_FFFF))
        );
    }

    // (f) Self-connection (remote peer_id == local peer_id).
    {
        let ih = sample_info_hash(0x33);
        let dup_id = sample_peer_id(1);
        let local_hs = PeerHandshake::new(ih, dup_id);
        let remote_hs = PeerHandshake::new(ih, dup_id);
        let Ok(mut s) = PeerWireSession::new_inbound(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            local_hs,
            &[ih],
            Some(ih),
            PeerWireSessionConfig {
                mse_policy: MsePolicy::Disabled,
                ..PeerWireSessionConfig::default()
            },
            0,
        ) else {
            panic!("session");
        };
        assert!(matches!(
            s.on_bytes(&remote_hs.to_bytes(), 0),
            Err(WireError::ProtocolViolation(_))
        ));
    }

    // Also verify >131k-piece torrent (200,000 pieces = 25,000-byte Bitfield) works within 4 MiB!
    {
        let num_pieces = 200_000_u32;
        let bf_bytes = vec![0xAA_u8; PeerBitfield::expected_byte_len(num_pieces)];
        let mut s = new_connected_plaintext_session(
            true,
            true,
            num_pieces,
            u64::from(num_pieces).saturating_mul(16_384),
            sample_peer_id(2),
        );
        let mut wire = Vec::new();
        assert!(
            codec
                .encode(&PeerMessage::Bitfield(bf_bytes), &mut wire)
                .is_ok()
        );
        let Ok(evs) = s.on_bytes(&wire, 10) else {
            panic!("200k-piece bitfield must decode cleanly");
        };
        assert_eq!(evs, vec![PeerWireEvent::BitfieldInitialized]);
        assert_eq!(s.peer_bitfield().have_count(), 100_000);
    }
}

#[test]
fn wire_03_chunked_prng_frame_and_hostile_extension_fuzz_stress() {
    let mut rng = SimRng::from_seed(0xF022_0003);
    let mut enc_codec = StandardWireCodec::default();

    // 1) 2,500 valid PRNG-payload frames sliced into random 1..=69 byte chunks through WireRingBuffer.
    let mut stream_bytes = Vec::new();
    let mut expected_msgs = Vec::new();
    for idx in 0_u32..500 {
        let mut block = vec![0_u8; 16_384];
        SimRng::fill_pattern_at(0xBEEF, u64::from(idx).saturating_mul(16_384), &mut block);
        let msg = match idx.checked_rem(5).unwrap_or(0) {
            0 => PeerMessage::Piece {
                index: idx,
                begin: 0,
                data: block,
            },
            1 => {
                let mut bf = vec![0_u8; 2048];
                rng.fill_bytes(&mut bf);
                PeerMessage::Bitfield(bf)
            }
            2 => {
                let mut ext = vec![0_u8; 311];
                rng.fill_bytes(&mut ext);
                PeerMessage::Extended {
                    id: 7,
                    payload: ext,
                }
            }
            3 => PeerMessage::Hashes {
                pieces_root: [0x55_u8; 32],
                base_layer: 0,
                index: 0,
                length: 2,
                proof_layers: 1,
                hashes: vec![[0xAA_u8; 32], [0xBB_u8; 32]],
            },
            _ => PeerMessage::KeepAlive,
        };
        assert!(enc_codec.encode(&msg, &mut stream_bytes).is_ok());
        expected_msgs.push(msg);
    }

    let mut ring = WireRingBuffer::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
    let mut dec_codec = StandardWireCodec::default();
    let mut decoded_msgs = Vec::new();
    let mut pos = 0_usize;
    while pos < stream_bytes.len() {
        let step = usize::try_from(rng.gen_range_u64(69))
            .unwrap_or(0)
            .saturating_add(1);
        let end = pos.saturating_add(step).min(stream_bytes.len());
        let Some(chunk) = stream_bytes.get(pos..end) else {
            break;
        };
        assert!(
            ring.feed_and_decode(chunk, &mut dec_codec, &mut decoded_msgs)
                .is_ok()
        );
        pos = end;
    }
    assert_eq!(decoded_msgs, expected_msgs);

    // 2) 5,000 hostile mutated inputs across codec + all extension decoders + MSE.
    let ih = sample_info_hash(0x77);
    for _ in 0..5_000 {
        let len = usize::try_from(rng.gen_range_u64(256)).unwrap_or(0);
        let mut hostile = vec![0_u8; len];
        rng.fill_bytes(&mut hostile);

        let mut c = StandardWireCodec::default();
        let mut r = WireRingBuffer::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
        let mut out = Vec::new();
        let step = usize::try_from(rng.gen_range_u64(69))
            .unwrap_or(0)
            .saturating_add(1);
        for chunk in hostile.chunks(step) {
            if r.feed_and_decode(chunk, &mut c, &mut out).is_err() {
                break;
            }
        }

        let _ = PeerHandshake::decode(&hostile);
        let _ = ExtendedHandshake::decode(&hostile);
        let _ = UtMetadataMsg::decode(&hostile, DEFAULT_MAX_METADATA_SIZE);
        let _ = UtPexMsg::decode(&hostile, DEFAULT_MAX_PEX_PEERS_PER_MSG);
        let _ = UploadOnlyMsg::decode(&hostile);
        let _ = DontHaveMsg::decode(&hostile);
        let _ = HolepunchMsg::decode(&hostile);

        if let Ok(mut resp) = MseResponder::with_params(
            MsePolicy::Required,
            &[ih],
            DhKeyPair::from_seed_bytes([0x88_u8; 32]),
            Vec::new(),
            Vec::new(),
        ) {
            for chunk in hostile.chunks(step) {
                if resp.feed_input(chunk).is_err() {
                    break;
                }
            }
        }
    }
}

#[test]
fn wire_04_bep54_donthave_and_blocklist_normalization() {
    // BEP 54 lt_donthave safety inside PeerWireSession.
    let mut s = new_connected_plaintext_session(true, true, 16, 16 * 16_384, sample_peer_id(2));
    let mut codec = StandardWireCodec::default();
    let mut wire = Vec::new();
    assert!(codec.encode(&PeerMessage::HaveAll, &mut wire).is_ok());
    assert!(s.on_bytes(&wire, 10).is_ok());
    assert!(s.peer_bitfield().is_seed());
    assert_eq!(s.peer_bitfield().have_count(), 16);

    // Clear piece 5 via lt_donthave (local id = 3 in Bep10Registry defaults).
    let lt_id = s.bep10().local_id(EXT_LT_DONTHAVE).unwrap_or(3);
    wire.clear();
    assert!(
        codec
            .encode(
                &PeerMessage::Extended {
                    id: lt_id,
                    payload: DontHaveMsg::encode(5).to_vec(),
                },
                &mut wire
            )
            .is_ok()
    );
    let Ok(evs) = s.on_bytes(&wire, 20) else {
        panic!("valid lt_donthave");
    };
    assert_eq!(evs, vec![PeerWireEvent::LtDontHave(5)]);
    assert!(!s.peer_bitfield().has(5));
    assert!(!s.peer_bitfield().is_seed());
    assert_eq!(s.peer_bitfield().have_count(), 15);

    // Duplicate lt_donthave(5) MUST NOT underflow have_count!
    assert!(s.on_bytes(&wire, 30).is_ok());
    assert_eq!(s.peer_bitfield().have_count(), 15);

    // Invalid piece index (>= 16) MUST reject cleanly without panic.
    wire.clear();
    assert!(
        codec
            .encode(
                &PeerMessage::Extended {
                    id: lt_id,
                    payload: DontHaveMsg::encode(16).to_vec(),
                },
                &mut wire
            )
            .is_ok()
    );
    assert!(matches!(
        s.on_bytes(&wire, 40),
        Err(WireError::ProtocolViolation(_))
    ));

    // IpBlocklist normalizing ::ffff:a.b.c.d -> a.b.c.d, UB-free /0 & /32, .p2p colon descriptions.
    let mut bl = IpBlocklist::new();
    let p2p_rules = "\
        # comment\n\
        Evil Tracker: Dept:198.51.100.0-198.51.100.255\n\
        203.0.113.7/32\n\
        ::ffff:192.0.2.0/120\n\
        2001:db8:1::/48\n";
    assert!(bl.add_p2p_rules(p2p_rules).is_ok());

    assert!(bl.is_blocked(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    assert!(bl.is_blocked(IpAddr::V6(Ipv4Addr::new(198, 51, 100, 42).to_ipv6_mapped())));
    assert!(bl.is_blocked(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
    assert!(bl.is_blocked(IpAddr::V6(Ipv4Addr::new(203, 0, 113, 7).to_ipv6_mapped())));
    assert!(bl.is_blocked(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))));
    assert!(!bl.is_blocked(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(
        bl.is_blocked(IpAddr::V6(
            "2001:db8:1::dead:beef"
                .parse()
                .unwrap_or(Ipv6Addr::LOCALHOST)
        ))
    );

    bl.clear();
    assert!(bl.is_empty());
    assert!(!bl.is_blocked(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));

    // /0 CIDR must match everything without shift UB, and NOT break when cleared.
    assert!(bl.add_cidr(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).is_ok());
    assert!(bl.is_blocked(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
}

#[test]
fn wire_04_slowloris_and_idle_timeout_enforcement_sim() {
    let clock = SimClock::new();
    let ih = sample_info_hash(0x55);
    let hs_local = PeerHandshake::new(ih, sample_peer_id(1));
    let hs_remote = PeerHandshake::new(ih, sample_peer_id(2));
    let peer_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let cfg = PeerWireSessionConfig {
        mse_policy: MsePolicy::Disabled,
        handshake_timeout_ms: 10_000,
        peer_timeout_ms: 120_000,
        ..PeerWireSessionConfig::default()
    };

    // (a) Accept + 0 bytes -> handshake_timeout disconnect at 10,000 ms.
    let Ok(s_silent) = PeerWireSession::new_inbound(
        peer_ip,
        hs_local,
        &[ih],
        Some(ih),
        cfg.clone(),
        clock.now_ms(),
    ) else {
        panic!("silent session");
    };
    let _ = clock.advance_ms(9_999);
    assert!(s_silent.on_tick(clock.now_ms()).is_ok());
    let _ = clock.advance_ms(1);
    assert!(matches!(
        s_silent.on_tick(clock.now_ms()),
        Err(WireError::ProtocolViolation(_))
    ));

    // (b) Slowloris: 1 valid byte every 2,000 ms STILL times out at absolute 10,000 ms!
    let clock_slow = SimClock::new();
    let Ok(mut s_slow) = PeerWireSession::new_inbound(
        peer_ip,
        hs_local,
        &[ih],
        Some(ih),
        cfg.clone(),
        clock_slow.now_ms(),
    ) else {
        panic!("slowloris session");
    };
    let hs_bytes = hs_remote.to_bytes();
    for step in 0_usize..5 {
        let Some(&byte) = hs_bytes.get(step) else {
            break;
        };
        let _ = clock_slow.advance_ms(2_000);
        if step < 4 {
            assert!(s_slow.on_bytes(&[byte], clock_slow.now_ms()).is_ok());
        } else {
            // At t = 10,000 ms, handshake deadline MUST trigger despite steady 1-byte drips!
            assert!(matches!(
                s_slow.on_bytes(&[byte], clock_slow.now_ms()),
                Err(WireError::ProtocolViolation(_))
            ));
        }
    }

    // (c) Handshake + silence -> peer_timeout disconnect at 120,000 ms;
    // (d) KeepAlive resets idle timer cleanly!
    let clock_idle = SimClock::new();
    let Ok(mut s_idle) =
        PeerWireSession::new_inbound(peer_ip, hs_local, &[ih], Some(ih), cfg, clock_idle.now_ms())
    else {
        panic!("idle session");
    };
    assert!(
        s_idle
            .on_bytes(&hs_remote.to_bytes(), clock_idle.now_ms())
            .is_ok()
    );
    let _ = clock_idle.advance_ms(100_000);
    assert!(s_idle.on_tick(clock_idle.now_ms()).is_ok());

    // KeepAlive resets idle timer at t = 100,000 ms.
    let mut codec = StandardWireCodec::default();
    let mut ka = Vec::new();
    assert!(codec.encode(&PeerMessage::KeepAlive, &mut ka).is_ok());
    let Ok(evs) = s_idle.on_bytes(&ka, clock_idle.now_ms()) else {
        panic!("keepalive");
    };
    assert_eq!(evs, vec![PeerWireEvent::KeepAlive]);

    // Survives past 120,000 ms (to 219,999 ms), disconnects at 220,000 ms.
    let _ = clock_idle.advance_ms(119_999);
    assert!(s_idle.on_tick(clock_idle.now_ms()).is_ok());
    let _ = clock_idle.advance_ms(1);
    assert!(matches!(
        s_idle.on_tick(clock_idle.now_ms()),
        Err(WireError::ProtocolViolation(_))
    ));
}

#[test]
fn extensions_bep9_bep10_bep11_bep21_bep52_bep55_conformance() {
    // BEP 10 strict ID 0 disable semantics + full metadata fields.
    let mut ext_hs = ExtendedHandshake::default();
    ext_hs.m.insert(EXT_UT_METADATA.to_owned(), 2);
    ext_hs.m.insert(EXT_UT_PEX.to_owned(), 3);
    ext_hs.v = Some("CleanClient 1.0".to_owned());
    ext_hs.p = Some(51413);
    ext_hs.yourip = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    ext_hs.ipv4 = Some(Ipv4Addr::new(198, 41, 0, 4));
    ext_hs.ipv6 = Some(
        "2606:4700:4700::1111"
            .parse()
            .unwrap_or(Ipv6Addr::LOCALHOST),
    );
    ext_hs.reqq = Some(250);
    ext_hs.metadata_size = Some(20_000);
    ext_hs.upload_only = Some(true);

    let encoded_hs = ext_hs.encode();
    let Ok(decoded_hs) = ExtendedHandshake::decode(&encoded_hs) else {
        panic!("BEP 10 handshake decode");
    };
    assert_eq!(decoded_hs, ext_hs);

    let mut reg = Bep10Registry::with_standard_defaults(false);
    reg.apply_remote_handshake(&decoded_hs);
    assert_eq!(reg.remote_id(EXT_UT_METADATA), Some(2));
    assert_eq!(reg.remote_id(EXT_UT_PEX), Some(3));
    assert_eq!(reg.lookup_local(0), None);

    // Dynamic ID 0 disables ut_pex!
    let mut disable_pex = ExtendedHandshake::default();
    disable_pex.m.insert(EXT_UT_PEX.to_owned(), 0);
    reg.apply_remote_handshake(&disable_pex);
    assert_eq!(reg.remote_id(EXT_UT_PEX), None);

    // BEP 9 ut_metadata: exact 16 KiB non-last block length, max cap, reject, hybrid dual-hash.
    let mut raw_info = vec![0_u8; 20_000];
    SimRng::fill_pattern_at(888, 0, &mut raw_info);
    let v1_hash = InfoHashV1(Sha1::digest(&raw_info).into());
    let v2_hash = InfoHashV2(sha256(&raw_info));
    let wrong_v2 = InfoHashV2([0xFF_u8; 32]);

    // Reject oversized total_size before allocation.
    let bad_meta = UtMetadataMsg::Data {
        piece: 0,
        total_size: 8 * 1024 * 1024,
        data: vec![0_u8; 16_384],
    }
    .encode();
    assert_eq!(
        UtMetadataMsg::decode(&bad_meta, DEFAULT_MAX_METADATA_SIZE),
        Err(WireError::FrameTooLarge(8 * 1024 * 1024))
    );

    // Reject non-16 KiB non-last block length!
    let mut bad_chunk_dict = BTreeMap::new();
    bad_chunk_dict.insert(b"msg_type".to_vec(), bt_bencode::BencodeValue::Int(1));
    bad_chunk_dict.insert(b"piece".to_vec(), bt_bencode::BencodeValue::Int(0));
    bad_chunk_dict.insert(
        b"total_size".to_vec(),
        bt_bencode::BencodeValue::Int(20_000),
    );
    let mut short_non_last =
        bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(bad_chunk_dict));
    short_non_last.extend_from_slice(&[1_u8; 16_383]);
    assert_eq!(
        UtMetadataMsg::decode(&short_non_last, DEFAULT_MAX_METADATA_SIZE),
        Err(WireError::InvalidMessageLength)
    );

    // Hybrid dual-hash mismatch detection: matches v1 but NOT v2 -> HashMismatch!
    let mut hybrid_bad = MetadataAssembler::new(
        InfoHashSet::Hybrid {
            v1: v1_hash,
            v2: wrong_v2,
        },
        DEFAULT_MAX_METADATA_SIZE,
    );
    assert_eq!(hybrid_bad.announce_size(20_000), Ok(2));
    assert_eq!(hybrid_bad.next_request(1, 0), Some(0));
    assert_eq!(hybrid_bad.next_request(2, 0), Some(1));
    let (Some(p0), Some(p1)) = (raw_info.get(..16_384), raw_info.get(16_384..)) else {
        panic!("info slices");
    };
    assert_eq!(
        hybrid_bad.on_data(1, 0, 20_000, p0),
        Ok(MetadataAssemblyStatus::InProgress)
    );
    assert_eq!(
        hybrid_bad.on_data(2, 1, 20_000, p1),
        Ok(MetadataAssemblyStatus::HashMismatch {
            contributors: vec![1, 2]
        })
    );

    // Valid hybrid assembly with Reject failover + unsolicited rejection!
    let mut hybrid_ok = MetadataAssembler::new(
        InfoHashSet::Hybrid {
            v1: v1_hash,
            v2: v2_hash,
        },
        DEFAULT_MAX_METADATA_SIZE,
    );
    assert_eq!(hybrid_ok.announce_size(20_000), Ok(2));
    assert!(hybrid_ok.on_data(99, 0, 20_000, p0).is_err()); // unsolicited rejected without panic!
    assert_eq!(hybrid_ok.next_request(1, 0), Some(0));
    hybrid_ok.on_reject(1, 0);
    assert_eq!(hybrid_ok.next_request(2, 10), Some(0));
    assert_eq!(hybrid_ok.next_request(2, 10), Some(1));
    assert_eq!(
        hybrid_ok.on_data(2, 0, 20_000, p0),
        Ok(MetadataAssemblyStatus::InProgress)
    );
    assert_eq!(
        hybrid_ok.on_data(2, 1, 20_000, p1),
        Ok(MetadataAssemblyStatus::Completed(raw_info))
    );

    // BEP 11 ut_pex: LAN/bogon/port-0 filtering + optional added.f + sliding-window flood cap.
    let pex = UtPexMsg {
        added: vec![
            PexPeer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 51413),
                flags: PexFlags(PexFlags::ENCRYPTION),
            },
            PexPeer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 51413),
                flags: PexFlags(PexFlags::SEED),
            },
            PexPeer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(3, 5, 10, 1)), 51413), // AWS public!
                flags: PexFlags(PexFlags::ENCRYPTION | PexFlags::UTP),
            },
            PexPeer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0), // port 0 filtered!
                flags: PexFlags::empty(),
            },
        ],
        dropped: vec![],
        added6: vec![
            PexPeer {
                addr: SocketAddr::new(
                    IpAddr::V6("fe80::1".parse().unwrap_or(Ipv6Addr::LOCALHOST)),
                    51413,
                ),
                flags: PexFlags::empty(),
            },
            PexPeer {
                addr: SocketAddr::new(
                    IpAddr::V6(
                        "2606:4700:4700::1111"
                            .parse()
                            .unwrap_or(Ipv6Addr::LOCALHOST),
                    ),
                    51413,
                ),
                flags: PexFlags(PexFlags::HOLEPUNCH),
            },
        ],
        dropped6: vec![],
    };
    let encoded_pex = pex.encode_filtered();
    let Ok(decoded_pex) = UtPexMsg::decode(&encoded_pex, 100) else {
        panic!("ut_pex decode");
    };
    assert_eq!(decoded_pex.added.len(), 1);
    assert_eq!(
        decoded_pex.added.first().map(|p| p.addr),
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(3, 5, 10, 1)),
            51413
        ))
    );
    assert!(
        decoded_pex
            .added
            .first()
            .is_some_and(|p| p.flags.prefers_encryption() && p.flags.supports_utp())
    );
    assert_eq!(decoded_pex.added6.len(), 1);
    assert!(
        decoded_pex
            .added6
            .first()
            .is_some_and(|p| p.flags.supports_holepunch())
    );

    // Tolerate omitted added.f cleanly.
    let mut no_flags_dict = BTreeMap::new();
    no_flags_dict.insert(
        b"added".to_vec(),
        bt_bencode::BencodeValue::Bytes(vec![93, 184, 216, 34, 0x1A, 0xE1]),
    );
    let no_flags_bytes = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(no_flags_dict));
    let Ok(no_flags_pex) = UtPexMsg::decode(&no_flags_bytes, 100) else {
        panic!("ut_pex without added.f must succeed");
    };
    assert_eq!(no_flags_pex.added.len(), 1);
    assert_eq!(
        no_flags_pex.added.first().map(|p| p.flags),
        Some(PexFlags(0))
    );

    // Sliding-window flood cap.
    let mut limiter = PexRateLimiter::new(PexConfig {
        window_ms: 60_000,
        max_messages_per_window: 2,
        max_peers_per_category: 100,
    });
    assert!(limiter.check_and_record(1_000).is_ok());
    assert!(limiter.check_and_record(2_000).is_ok());
    assert!(limiter.check_and_record(3_000).is_err());
    assert!(limiter.check_and_record(61_001).is_ok());

    // BEP 21 upload_only + BEP 52 Hash messages + BEP 55 ut_holepunch.
    assert_eq!(
        UploadOnlyMsg::decode(&UploadOnlyMsg::encode(true)),
        Ok(true)
    );
    assert_eq!(
        UploadOnlyMsg::decode(&UploadOnlyMsg::encode(false)),
        Ok(false)
    );
    assert!(UploadOnlyMsg::decode(&[2]).is_err());

    let hp_ok = HolepunchMsg {
        msg_type: HolepunchMsgType::Connect,
        addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        port: 51413,
        error_code: 0,
    };
    assert_eq!(HolepunchMsg::decode(&hp_ok.encode()), Ok(hp_ok));
    assert!(hp_ok.validate_target(false).is_ok());

    let hp_ssrf = HolepunchMsg {
        msg_type: HolepunchMsgType::Connect,
        addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        port: 8080,
        error_code: 0,
    };
    assert!(hp_ssrf.validate_target(false).is_err());

    let mut codec = StandardWireCodec::default();
    let hash_msg = PeerMessage::Hashes {
        pieces_root: [0x12_u8; 32],
        base_layer: 0,
        index: 0,
        length: 1,
        proof_layers: 0,
        hashes: vec![[0x34_u8; 32]],
    };
    let mut buf = Vec::new();
    assert!(codec.encode(&hash_msg, &mut buf).is_ok());
    assert_eq!(codec.decode_next(&buf), Ok((Some(hash_msg), buf.len())));

    // Exact metadata last-piece mismatch & exact boundary multiple of 16_384.
    let mut last_short_dict = BTreeMap::new();
    last_short_dict.insert(b"msg_type".to_vec(), bt_bencode::BencodeValue::Int(1));
    last_short_dict.insert(b"piece".to_vec(), bt_bencode::BencodeValue::Int(1));
    last_short_dict.insert(
        b"total_size".to_vec(),
        bt_bencode::BencodeValue::Int(20_000),
    );
    let mut bad_last = bt_bencode::encode_value(&bt_bencode::BencodeValue::Dict(last_short_dict));
    bad_last.extend_from_slice(&[9_u8; 3_615]); // expected 3_616!
    assert_eq!(
        UtMetadataMsg::decode(&bad_last, DEFAULT_MAX_METADATA_SIZE),
        Err(WireError::InvalidMessageLength)
    );

    let exact_32k = UtMetadataMsg::Data {
        piece: 1,
        total_size: 32_768,
        data: vec![7_u8; 16_384],
    };
    assert_eq!(
        UtMetadataMsg::decode(&exact_32k.encode(), DEFAULT_MAX_METADATA_SIZE),
        Ok(exact_32k)
    );
}

#[test]
fn wire_02_mse_leading_zero_shared_secret_left_padding() {
    // x_a = 2, x_b = 3 => S = 2^6 = 64 (95 leading 0x00 bytes in 96-byte big-endian S).
    let ih = sample_info_hash(0x99);
    let Ok(kp_a) = DhKeyPair::from_private_bytes(&[2_u8]) else {
        panic!("private key 2 valid");
    };
    let Ok(kp_b) = DhKeyPair::from_private_bytes(&[3_u8]) else {
        panic!("private key 3 valid");
    };
    let Ok(s) = kp_a.compute_shared_secret(kp_b.public_bytes()) else {
        panic!("shared secret");
    };
    assert_eq!(s.get(..95), Some([0_u8; 95].as_slice()));
    assert_eq!(s.get(95), Some(&64_u8));

    let Ok(mut init) = MseInitiator::with_params(
        MsePolicy::Required,
        ih,
        kp_a,
        vec![1, 2, 3],
        vec![4, 5],
        b"hello-leading-zero".to_vec(),
    ) else {
        panic!("init");
    };
    let Ok(mut resp) =
        MseResponder::with_params(MsePolicy::Required, &[ih], kp_b, vec![6, 7], vec![8, 9, 10])
    else {
        panic!("resp");
    };

    let s1 = init.take_outbound();
    assert_eq!(resp.feed_input(&s1), Ok(MseStepOutcome::Pending));
    let s2 = resp.take_outbound();
    assert_eq!(init.feed_input(&s2), Ok(MseStepOutcome::Pending));
    let s3 = init.take_outbound();
    let Ok(MseStepOutcome::Completed {
        matched_skey,
        mode: mut resp_mode,
        trailing_data,
    }) = resp.feed_input(&s3)
    else {
        panic!("responder complete");
    };
    assert_eq!(matched_skey, Some(ih));
    assert_eq!(trailing_data, b"hello-leading-zero");
    let s4 = resp.take_outbound();
    let Ok(MseStepOutcome::Completed {
        mode: mut init_mode,
        ..
    }) = init.feed_input(&s4)
    else {
        panic!("initiator complete");
    };
    let mut msg = b"post-handshake-prng-check".to_vec();
    init_mode.encrypt(&mut msg);
    resp_mode.decrypt(&mut msg);
    assert_eq!(msg, b"post-handshake-prng-check");
}

#[test]
fn handshake_reserved_bits_ring_wrap_and_session_extensions() {
    let ih = sample_info_hash(0x66);
    let hs = PeerHandshake::new(ih, sample_peer_id(5))
        .with_dht(true)
        .with_fast(true)
        .with_extended(true)
        .with_v2(true);
    assert!(hs.supports_dht());
    assert!(hs.supports_fast());
    assert!(hs.supports_extended());
    assert!(hs.supports_v2());
    assert_eq!(hs.reserved.get(5).copied(), Some(0x10));
    assert_eq!(hs.reserved.get(7).copied(), Some(0x15));

    // Incremental handshake prefix rejection on byte 0 mismatch.
    assert_eq!(
        PeerHandshake::decode(&[20]),
        Err(WireError::MalformedHandshake)
    );
    assert_eq!(PeerHandshake::decode(&[19, b'B']), Ok(None));

    // Pre-allocation header rejection for oversized Bitfield & Piece on only 5 bytes!
    let mut strict_codec = StandardWireCodec::with_config(WireConfig {
        max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        expected_bitfield_len: Some(13),
        max_piece_data_size: Some(16_384),
    });
    let mut five_bf = Vec::from(1001_u32.to_be_bytes());
    five_bf.push(5); // Bitfield ID
    assert_eq!(
        strict_codec.decode_next(&five_bf),
        Err(WireError::InvalidBitfield)
    );
    let mut five_piece = Vec::from((9_u32 + 32_768).to_be_bytes());
    five_piece.push(7); // Piece ID
    assert_eq!(
        strict_codec.decode_next(&five_piece),
        Err(WireError::FrameTooLarge(9 + 32_768))
    );

    // Ring buffer wrap-around preserving PRNG payload across head > 0 boundary.
    let mut ring = WireRingBuffer::with_max_frame_size(DEFAULT_MAX_FRAME_SIZE);
    let mut codec = StandardWireCodec::default();
    let mut frame1 = Vec::new();
    let mut data1 = vec![0_u8; 3000];
    SimRng::fill_pattern_at(111, 0, &mut data1);
    assert!(
        codec
            .encode(
                &PeerMessage::Piece {
                    index: 0,
                    begin: 0,
                    data: data1.clone()
                },
                &mut frame1
            )
            .is_ok()
    );
    // Partially consume to leave head non-zero, then wrap tail across initial 4096 boundary.
    let Some((first_half, second_half)) = frame1.split_at_checked(1500) else {
        panic!("split");
    };
    assert!(ring.push_slice(first_half).is_ok());
    ring.consume(1500); // empty resets head=0, so push 3500 bytes, decode part, then wrap!
    let mut keepalives = Vec::new();
    for _ in 0..800 {
        assert!(
            codec
                .encode(&PeerMessage::KeepAlive, &mut keepalives)
                .is_ok()
        );
    }
    assert!(ring.push_slice(&keepalives).is_ok());
    let mut ka_count = 0_usize;
    while matches!(
        ring.decode_next(&mut codec),
        Ok(Some(PeerMessage::KeepAlive))
    ) {
        ka_count = ka_count.saturating_add(1);
        if ka_count == 750 {
            break;
        }
    }
    assert_eq!(ka_count, 750);
    // Now head = 3000, len = 200 inside 4096 buffer; pushing frame1 wraps around end!
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(first_half);
    rebuilt.extend_from_slice(second_half);
    assert!(ring.push_slice(&rebuilt).is_ok());
    let mut decoded_all = Vec::new();
    while let Ok(Some(m)) = ring.decode_next(&mut codec) {
        decoded_all.push(m);
    }
    assert_eq!(decoded_all.len(), 51);
    assert_eq!(
        decoded_all.last(),
        Some(&PeerMessage::Piece {
            index: 0,
            begin: 0,
            data: data1
        })
    );

    // Low-piece-count ALLOWED_FAST terminates cleanly with <= num_pieces.
    let small_fast = allowed_fast_set(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), &ih, 3, 10);
    assert_eq!(small_fast.len(), 3);

    // PeerWireSession BEP 27 private=true rejects ut_pex + dispatches UploadOnly/UtHolepunch/Hashes.
    let mut priv_cfg = PeerWireSessionConfig {
        mse_policy: MsePolicy::Disabled,
        num_pieces: 16,
        piece_length: 16_384,
        total_length: 16 * 16_384,
        is_private: true,
        ..PeerWireSessionConfig::default()
    };
    let hs_local = PeerHandshake::new(ih, sample_peer_id(1))
        .with_fast(true)
        .with_extended(true);
    let hs_remote = PeerHandshake::new(ih, sample_peer_id(2))
        .with_fast(true)
        .with_extended(true);
    let Ok(mut s_priv) = PeerWireSession::new_inbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        hs_local,
        &[ih],
        Some(ih),
        priv_cfg.clone(),
        0,
    ) else {
        panic!("priv session");
    };
    assert!(s_priv.on_bytes(&hs_remote.to_bytes(), 0).is_ok());
    let mut pex_wire = Vec::new();
    assert!(
        codec
            .encode(
                &PeerMessage::Extended {
                    id: 2, // ut_pex disabled on private!
                    payload: UtPexMsg::default().encode_filtered(),
                },
                &mut pex_wire
            )
            .is_ok()
    );
    assert!(matches!(
        s_priv.on_bytes(&pex_wire, 10),
        Err(WireError::ProtocolViolation(_))
    ));

    // Public session dispatches UploadOnly, UtHolepunch, and HashRequest.
    priv_cfg.is_private = false;
    let Ok(mut s_pub) = PeerWireSession::new_inbound(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        hs_local,
        &[ih],
        Some(ih),
        priv_cfg,
        0,
    ) else {
        panic!("pub session");
    };
    assert!(s_pub.on_bytes(&hs_remote.to_bytes(), 0).is_ok());
    let mut combo = Vec::new();
    assert!(
        codec
            .encode(
                &PeerMessage::Extended {
                    id: 4,
                    payload: UploadOnlyMsg::encode(true).to_vec(),
                },
                &mut combo
            )
            .is_ok()
    );
    let hp = HolepunchMsg {
        msg_type: HolepunchMsgType::Rendezvous,
        addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        port: 51413,
        error_code: 0,
    };
    assert!(
        codec
            .encode(
                &PeerMessage::Extended {
                    id: 5,
                    payload: hp.encode(),
                },
                &mut combo
            )
            .is_ok()
    );
    let hr = PeerMessage::HashRequest {
        pieces_root: [0xAB_u8; 32],
        base_layer: 0,
        index: 0,
        length: 2,
        proof_layers: 1,
    };
    assert!(codec.encode(&hr, &mut combo).is_ok());
    let Ok(evs) = s_pub.on_bytes(&combo, 20) else {
        panic!("pub session extension dispatch");
    };
    assert_eq!(
        evs,
        vec![
            PeerWireEvent::UploadOnly(true),
            PeerWireEvent::UtHolepunch(hp),
            PeerWireEvent::HashRequest {
                pieces_root: [0xAB_u8; 32],
                base_layer: 0,
                index: 0,
                length: 2,
                proof_layers: 1,
            },
        ]
    );
}

#[test]
fn sec01_hash_request_oom_and_invalid_bounds_rejected_without_allocation() {
    let mut codec = StandardWireCodec::default();
    let make_hash_req_frame = |index: u32, length: u32| {
        let mut frame = Vec::with_capacity(47);
        frame.extend_from_slice(&43_u32.to_be_bytes());
        frame.push(crate::codec::msg_id::HASH_REQUEST);
        frame.extend_from_slice(&[0xCD_u8; 32]);
        frame.push(0); // base_layer
        frame.extend_from_slice(&index.to_be_bytes());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.push(0); // proof_layers
        frame
    };

    // 47-byte HashRequest claiming length = 0x4000_0000 must fail immediately on decode.
    let oom_frame = make_hash_req_frame(0, 0x4000_0000);
    assert_eq!(oom_frame.len(), 47);
    assert!(matches!(
        codec.decode_next(&oom_frame),
        Err(WireError::ProtocolViolation(_))
    ));

    // Non-power-of-two, > 512, and unaligned index must also fail closed.
    assert!(matches!(
        codec.decode_next(&make_hash_req_frame(0, 3)),
        Err(WireError::ProtocolViolation(_))
    ));
    assert!(matches!(
        codec.decode_next(&make_hash_req_frame(0, 1024)),
        Err(WireError::ProtocolViolation(_))
    ));
    assert!(matches!(
        codec.decode_next(&make_hash_req_frame(1, 2)),
        Err(WireError::ProtocolViolation(_))
    ));
}

#[test]
fn seeding_over_300_blocks_and_duplicate_request_dedup_in_session() {
    let mut s = new_connected_plaintext_session(true, true, 350, 350 * 16_384, sample_peer_id(2));
    assert!(s.set_am_choking(false).is_ok());
    let mut codec = StandardWireCodec::default();
    let payload = vec![0x77_u8; 16_384];

    // 1. Seed 320 blocks (> 250 max_inbound_requests): sending Piece removes from inbound_requests.
    for p in 0..320_u32 {
        let mut frame = Vec::new();
        assert!(
            codec
                .encode(
                    &PeerMessage::Request {
                        index: p,
                        begin: 0,
                        length: 16_384,
                    },
                    &mut frame,
                )
                .is_ok()
        );
        let Ok(evs) = s.on_bytes(&frame, u64::from(p).saturating_add(1)) else {
            panic!("request {p} unexpectedly failed");
        };
        assert_eq!(evs.len(), 1);
        assert_eq!(s.inbound_request_count(), 1);
        assert!(
            s.send_message(&PeerMessage::Piece {
                index: p,
                begin: 0,
                data: payload.clone(),
            })
            .is_ok()
        );
        assert_eq!(s.inbound_request_count(), 0);
    }

    // 2. Flood 300 duplicate in-flight requests for (0, 0, 16_384): only 1st emits event, no disconnect.
    let mut dup_buf = Vec::new();
    for _ in 0..300 {
        assert!(
            codec
                .encode(
                    &PeerMessage::Request {
                        index: 0,
                        begin: 0,
                        length: 16_384,
                    },
                    &mut dup_buf,
                )
                .is_ok()
        );
    }
    let Ok(dup_evs) = s.on_bytes(&dup_buf, 500) else {
        panic!("duplicate in-flight requests must be ignored cleanly, not overflow reqq");
    };
    assert_eq!(dup_evs.len(), 1);
    assert_eq!(s.inbound_request_count(), 1);

    // 3. RejectRequest clears inbound_requests, and set_am_choking(true) clears non-allowed-fast.
    assert!(
        s.send_message(&PeerMessage::RejectRequest {
            index: 0,
            begin: 0,
            length: 16_384,
        })
        .is_ok()
    );
    assert_eq!(s.inbound_request_count(), 0);

    let mut req1 = Vec::new();
    assert!(
        codec
            .encode(
                &PeerMessage::Request {
                    index: 1,
                    begin: 0,
                    length: 16_384,
                },
                &mut req1,
            )
            .is_ok()
    );
    assert!(s.on_bytes(&req1, 510).is_ok());
    assert_eq!(s.inbound_request_count(), 1);
    assert!(s.set_am_choking(true).is_ok());
    assert_eq!(s.inbound_request_count(), 0);
}

#[test]
fn sec19_bep10_private_disables_ut_pex_and_ut_holepunch() {
    let priv_reg = Bep10Registry::with_standard_defaults(true);
    assert!(priv_reg.local_id(EXT_UT_METADATA).is_some());
    assert!(priv_reg.local_id(EXT_LT_DONTHAVE).is_some());
    assert!(priv_reg.local_id(EXT_UPLOAD_ONLY).is_some());
    assert_eq!(priv_reg.local_id(EXT_UT_PEX), None);
    assert_eq!(priv_reg.local_id(EXT_UT_HOLEPUNCH), None);

    let pub_reg = Bep10Registry::with_standard_defaults(false);
    assert!(pub_reg.local_id(EXT_UT_PEX).is_some());
    assert!(pub_reg.local_id(EXT_UT_HOLEPUNCH).is_some());
}

#[test]
fn mse_production_constructors_emit_variable_nonzero_csprng_padding() {
    let ih = InfoHashV1([0x4B_u8; 20]);
    let mut init_first_lens = std::collections::BTreeSet::new();
    let mut resp_first_lens = std::collections::BTreeSet::new();

    for i in 0..16_u8 {
        let payload = format!("bt-handshake-{i}").into_bytes();
        let Ok(mut init) = MseInitiator::new(MsePolicy::Required, ih, payload.clone()) else {
            panic!("MseInitiator::new must succeed");
        };
        let Ok(mut resp) = MseResponder::new(MsePolicy::Required, &[ih]) else {
            panic!("MseResponder::new must succeed");
        };

        let flight1 = init.take_outbound();
        assert!(
            flight1.len() > DH_KEY_LEN && flight1.len() <= DH_KEY_LEN + MSE_MAX_PAD,
            "first flight must include non-zero CSPRNG PadA (got {} bytes)",
            flight1.len()
        );
        init_first_lens.insert(flight1.len());

        let step_r1 = resp.feed_input(&flight1);
        assert!(matches!(step_r1, Ok(MseStepOutcome::Pending)));
        let flight2 = resp.take_outbound();
        assert!(
            flight2.len() > DH_KEY_LEN && flight2.len() <= DH_KEY_LEN + MSE_MAX_PAD,
            "responder first flight must include non-zero CSPRNG PadB (got {} bytes)",
            flight2.len()
        );
        resp_first_lens.insert(flight2.len());

        let step_i2 = init.feed_input(&flight2);
        assert!(matches!(step_i2, Ok(MseStepOutcome::Pending)));
        let flight3 = init.take_outbound();
        let Ok(MseStepOutcome::Completed {
            matched_skey,
            mode: mut r_mode,
            trailing_data: r_ia,
        }) = resp.feed_input(&flight3)
        else {
            panic!("responder must complete MSE handshake");
        };
        assert_eq!(matched_skey, Some(ih));
        assert!(r_mode.is_encrypted());
        assert_eq!(r_ia, payload);

        let flight4 = resp.take_outbound();
        let Ok(MseStepOutcome::Completed {
            mode: mut i_mode, ..
        }) = init.feed_input(&flight4)
        else {
            panic!("initiator must complete MSE handshake");
        };
        assert!(i_mode.is_encrypted());

        let mut msg = b"ping-obfuscated".to_vec();
        i_mode.encrypt(&mut msg);
        assert_ne!(msg.as_slice(), b"ping-obfuscated");
        r_mode.decrypt(&mut msg);
        assert_eq!(msg.as_slice(), b"ping-obfuscated");
    }

    assert!(
        init_first_lens.len() > 1,
        "PadA lengths must vary across trials: {init_first_lens:?}"
    );
    assert!(
        resp_first_lens.len() > 1,
        "PadB lengths must vary across trials: {resp_first_lens:?}"
    );
}

#[test]
fn dh_keypair_debug_redacts_private_scalar() {
    let raw_priv = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09,
    ];
    let Ok(kp) = DhKeyPair::from_private_bytes(&raw_priv) else {
        panic!("from_private_bytes must succeed");
    };
    let dbg = format!("{kp:?}");
    assert!(
        dbg.contains("<REDACTED>"),
        "Debug must redact private: {dbg}"
    );
    assert!(
        !dbg.contains("18, 52, 86"),
        "Debug leaked decimal bytes: {dbg}"
    );
    assert!(!dbg.contains("12345678"), "Debug leaked hex scalar: {dbg}");
}

#[test]
fn pr210_extended_header_cap_and_geometry_ceiling() {
    use crate::codec::{DEFAULT_MAX_EXTENDED_SIZE, DecodedWireFrame};

    let mut codec =
        StandardWireCodec::for_torrent_geometry(100, 16 * 1024, DEFAULT_MAX_EXTENDED_SIZE);
    // 65 KiB Extended frame (prefix > DEFAULT_MAX_EXTENDED_SIZE) must fail on 5-byte header!
    let mut header = Vec::new();
    let oversized_len = (DEFAULT_MAX_EXTENDED_SIZE + 2).to_be_bytes();
    header.extend_from_slice(&oversized_len);
    header.push(crate::codec::msg_id::EXTENDED);
    assert!(matches!(
        codec.decode_next(&header),
        Err(WireError::FrameTooLarge(_))
    ));

    // Geometry config derives exact expected bitfield len and max piece block size.
    let cfg = WireConfig::for_torrent_geometry(100, 16 * 1024, DEFAULT_MAX_EXTENDED_SIZE);
    assert_eq!(cfg.expected_bitfield_len, Some(13));
    assert_eq!(cfg.max_piece_data_size, Some(16 * 1024));
    assert!(cfg.max_frame_size < DEFAULT_MAX_FRAME_SIZE);

    // Direct-to-slab piece callback receives exact borrowed payload bytes.
    let mut enc_codec = StandardWireCodec::default();
    let mut wire = Vec::new();
    let payload = vec![0x4B_u8; 16 * 1024];
    assert!(
        enc_codec
            .encode(
                &PeerMessage::Piece {
                    index: 7,
                    begin: 32768,
                    data: payload.clone(),
                },
                &mut wire,
            )
            .is_ok()
    );
    let mut ring = WireRingBuffer::with_max_frame_size(cfg.max_frame_size);
    let mut out = Vec::new();
    let mut captured = Vec::new();
    let res = ring.feed_and_decode_with_piece_handler(
        &wire,
        &mut codec,
        &mut out,
        &mut |idx, begin, data| {
            assert_eq!(idx, 7);
            assert_eq!(begin, 32768);
            captured.extend_from_slice(data);
            Ok(())
        },
    );
    assert!(res.is_ok());
    assert_eq!(captured, payload);
    assert_eq!(
        out,
        vec![DecodedWireFrame::PieceHandled {
            index: 7,
            begin: 32768,
            len: 16 * 1024
        }]
    );
}

#[test]
fn pr210_bep10_registry_replaces_and_caps_remote_map() {
    use crate::extended::MAX_REMOTE_BEP10_ENTRIES;

    let mut reg = Bep10Registry::with_standard_defaults(false);
    let mut hs1 = ExtendedHandshake::default();
    for idx in 0..80_u8 {
        hs1.m.insert(
            format!("custom_ext_{idx:03}"),
            (idx % 200).saturating_add(1),
        );
    }
    hs1.m.insert(EXT_UT_METADATA.to_owned(), 9);
    reg.apply_remote_handshake(&hs1);
    // Known extension is retained within cap; total stored keys never exceed MAX_REMOTE_BEP10_ENTRIES.
    assert_eq!(reg.remote_id(EXT_UT_METADATA), Some(9));
    let mut present_custom = 0_usize;
    for idx in 0..80_u8 {
        if reg.remote_id(&format!("custom_ext_{idx:03}")).is_some() {
            present_custom = present_custom.saturating_add(1);
        }
    }
    assert!(present_custom < MAX_REMOTE_BEP10_ENTRIES);

    // Second Extended { id: 0 } handshake replaces previous remote mappings cleanly.
    let mut hs2 = ExtendedHandshake::default();
    hs2.m.insert(EXT_UT_PEX.to_owned(), 4);
    reg.apply_remote_handshake(&hs2);
    assert_eq!(reg.remote_id(EXT_UT_PEX), Some(4));
    assert_eq!(reg.remote_id(EXT_UT_METADATA), None);
}

#[test]
fn pr210_blocklist_v6_mirrors_mapped_v4_parses_v6_p2p_and_flags_bogons() {
    let mut bl = IpBlocklist::new();
    assert!(bl.add_cidr(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).is_ok());
    let mapped: IpAddr = "::ffff:1.2.3.4"
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let v4: IpAddr = "1.2.3.4".parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert!(bl.is_blocked(mapped));
    assert!(bl.is_blocked(v4));

    let mut p2p = IpBlocklist::new();
    let rules = "RangeDesc:2001:db8::1-2001:db8::ff\nSlash/Org:198.51.100.0-198.51.100.10\n";
    assert!(p2p.add_p2p_rules(rules).is_ok());
    assert!(
        p2p.is_blocked(
            "2001:db8::42"
                .parse()
                .unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST))
        )
    );
    assert!(
        p2p.is_blocked(
            "198.51.100.5"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        )
    );

    for bogon in ["64:ff9b::1", "2002::1", "2001::1", "fec0::1", "100::1"] {
        let ip: IpAddr = bogon.parse().unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert!(is_bogon_or_local_ip(ip), "expected bogon for {bogon}");
    }
    assert!(!is_bogon_or_local_ip(
        "2606:4700:4700::1111"
            .parse()
            .unwrap_or(IpAddr::V6(Ipv6Addr::LOCALHOST))
    ));
}

#[test]
fn pr210_mse_in_place_decrypt_and_resolver_equivalence() {
    use std::sync::Arc;

    let ih = InfoHashV1([0x5A_u8; 20]);
    let expected_req2 = mse_req2_hash(&ih);
    let resolver: crate::mse::MseReq2Resolver = Arc::new(move |cand| {
        if *cand == expected_req2 {
            Some(ih)
        } else {
            None
        }
    });

    let mut init = MseInitiator::new(MsePolicy::Required, ih, Vec::new())
        .unwrap_or_else(|e| panic!("init: {e}"));
    let mut resp = MseResponder::new_with_resolver(MsePolicy::Required, resolver)
        .unwrap_or_else(|e| panic!("resp: {e}"));

    let f1 = init.take_outbound();
    assert!(matches!(resp.feed_input(&f1), Ok(MseStepOutcome::Pending)));
    let f2 = resp.take_outbound();
    assert!(matches!(init.feed_input(&f2), Ok(MseStepOutcome::Pending)));
    let f3 = init.take_outbound();
    let Ok(MseStepOutcome::Completed {
        matched_skey,
        mode: mut r_mode,
        ..
    }) = resp.feed_input(&f3)
    else {
        panic!("responder must complete via O(1) resolver");
    };
    assert_eq!(matched_skey, Some(ih));
    let f4 = resp.take_outbound();
    let Ok(MseStepOutcome::Completed {
        mode: mut i_mode, ..
    }) = init.feed_input(&f4)
    else {
        panic!("initiator must complete");
    };

    let plaintext = b"0123456789abcdef-slice-wise-rc4-fastpath".repeat(64);
    let mut buf_a = plaintext.clone();
    let mut buf_b = plaintext.clone();
    let mut r_clone = r_mode.clone();

    i_mode.encrypt_in_place(&mut buf_a);
    buf_b.copy_from_slice(&buf_a);
    r_mode.decrypt(&mut buf_a);
    r_clone.decrypt_in_place(&mut buf_b);
    assert_eq!(buf_a, plaintext);
    assert_eq!(buf_b, plaintext);
}
