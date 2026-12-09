#![no_main]
#![forbid(unsafe_code)]

use bt_metainfo::InfoHashV1;
use bt_wire::{
    DH_KEY_LEN, DhKeyPair, MseInitiator, MsePolicy, MseResponder, MseStepOutcome,
    validate_peer_public_key,
};
use libfuzzer_sys::fuzz_target;

fn xor_slice_with_fuzz(buf: &mut [u8], fuzz: &[u8]) {
    if fuzz.is_empty() {
        return;
    }
    for (i, b) in buf.iter_mut().enumerate() {
        if let Some(&f) = fuzz.get(i % fuzz.len()) {
            *b ^= f;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() >= DH_KEY_LEN {
        let mut pub_key = [0_u8; DH_KEY_LEN];
        if let Some(slice) = data.get(..DH_KEY_LEN) {
            pub_key.copy_from_slice(slice);
            let _ = validate_peer_public_key(&pub_key);
            let kp = DhKeyPair::from_seed_bytes([0x42_u8; 32]);
            let _ = kp.compute_shared_secret(&pub_key);
        }
    }

    let info_hash = InfoHashV1([0xAB_u8; 20]);
    let init_kp = DhKeyPair::from_seed_bytes([0x11_u8; 32]);
    let resp_kp = DhKeyPair::from_seed_bytes([0x22_u8; 32]);

    for policy in [
        MsePolicy::Disabled,
        MsePolicy::Preferred,
        MsePolicy::Required,
    ] {
        if let Ok(mut init) = MseInitiator::with_params(
            policy,
            info_hash,
            init_kp.clone(),
            Vec::new(),
            Vec::new(),
            b"initial-payload".to_vec(),
        ) {
            let _ = init.feed_input(data);
        }

        if let Ok(mut resp) = MseResponder::with_params(
            policy,
            &[info_hash],
            resp_kp.clone(),
            Vec::new(),
            Vec::new(),
        ) {
            let _ = resp.feed_input(data);
        }
    }

    // Full deterministic Initiator <-> Responder DH exchange exercising post-DH RC4 /
    // crypto_provide / crypto_select / PadC / PadD / IA paths.
    let pad_a = data.get(..data.len().min(64)).unwrap_or(&[]).to_vec();
    let pad_b = data
        .get(1..1 + data.len().saturating_sub(1).min(64))
        .unwrap_or(&[])
        .to_vec();
    let pad_c = data
        .get(2..2 + data.len().saturating_sub(2).min(32))
        .unwrap_or(&[])
        .to_vec();
    let pad_d = data
        .get(3..3 + data.len().saturating_sub(3).min(32))
        .unwrap_or(&[])
        .to_vec();
    let ia = data.get(..data.len().min(128)).unwrap_or(&[]).to_vec();

    for policy in [MsePolicy::Required, MsePolicy::Preferred] {
        if let (Ok(mut init), Ok(mut resp)) = (
            MseInitiator::with_params(
                policy,
                info_hash,
                init_kp.clone(),
                pad_a.clone(),
                pad_c.clone(),
                ia.clone(),
            ),
            MseResponder::with_params(
                policy,
                &[info_hash],
                resp_kp.clone(),
                pad_b.clone(),
                pad_d.clone(),
            ),
        ) {
            let step1 = init.take_outbound();
            if resp.feed_input(&step1).is_ok() {
                let step2 = resp.take_outbound();
                if let Ok(init_outcome) = init.feed_input(&step2) {
                    let step3 = init.take_outbound();
                    let resp_res = resp.feed_input(&step3);
                    let step4 = resp.take_outbound();
                    let init_final = if matches!(init_outcome, MseStepOutcome::Pending) {
                        init.feed_input(&step4)
                    } else {
                        Ok(init_outcome)
                    };

                    if let (
                        Ok(MseStepOutcome::Completed { mut mode, .. }),
                        Ok(MseStepOutcome::Completed {
                            mode: mut resp_mode,
                            ..
                        }),
                    ) = (init_final, resp_res)
                    {
                        let mut buf = data.to_vec();
                        mode.encrypt(&mut buf);
                        resp_mode.decrypt(&mut buf);
                        assert_eq!(buf, data);
                    }
                }
            }
        }
    }

    // Mutate post-DH handshake frames (step 2 & step 3) using fuzz bytes so VC,
    // crypto_select, and PadC/PadD error branches after DH are also exercised.
    if !data.is_empty()
        && let (Ok(mut init), Ok(mut resp)) = (
            MseInitiator::with_params(
                MsePolicy::Required,
                info_hash,
                init_kp.clone(),
                Vec::new(),
                Vec::new(),
                b"ia".to_vec(),
            ),
            MseResponder::with_params(
                MsePolicy::Required,
                &[info_hash],
                resp_kp.clone(),
                Vec::new(),
                Vec::new(),
            ),
        )
    {
        let step1 = init.take_outbound();
        if resp.feed_input(&step1).is_ok() {
            let mut step2 = resp.take_outbound();
            if step2.len() > DH_KEY_LEN {
                if let Some(tail) = step2.get_mut(DH_KEY_LEN..) {
                    xor_slice_with_fuzz(tail, data);
                }
                let _ = init.feed_input(&step2);
            }
        }
    }

    // Fragmented 1..=69 byte feed across Required initiator and responder.
    if let Some((&first, rest)) = data.split_first() {
        let step = usize::from(first % 69).saturating_add(1);
        if let Ok(mut init) = MseInitiator::with_params(
            MsePolicy::Required,
            info_hash,
            init_kp,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ) {
            for chunk in rest.chunks(step) {
                if init.feed_input(chunk).is_err() {
                    break;
                }
            }
        }
        if let Ok(mut resp) = MseResponder::with_params(
            MsePolicy::Required,
            &[info_hash],
            resp_kp,
            Vec::new(),
            Vec::new(),
        ) {
            for chunk in rest.chunks(step) {
                if resp.feed_input(chunk).is_err() {
                    break;
                }
            }
        }
    }
});
