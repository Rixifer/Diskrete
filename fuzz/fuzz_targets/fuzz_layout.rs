#![no_main]
#![forbid(unsafe_code)]

use bt_core::layout::{
    Bep52HashQuery, build_bep52_hashes_proof, piece_layer_level, validate_bep52_hash_request,
    verify_bep52_hashes_proof,
};
use bt_metainfo::{merkle_root_from_nodes, merkle_root_from_piece_layer};
use libfuzzer_sys::fuzz_target;

fn read_u32_le(slice: &[u8]) -> u32 {
    let mut b = [0_u8; 4];
    for (dst, src) in b.iter_mut().zip(slice.iter()) {
        *dst = *src;
    }
    u32::from_le_bytes(b)
}

fn read_u64_le(slice: &[u8]) -> u64 {
    let mut b = [0_u8; 8];
    for (dst, src) in b.iter_mut().zip(slice.iter()) {
        *dst = *src;
    }
    u64::from_le_bytes(b)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 24 {
        return;
    }

    let raw_file_length = read_u64_le(data.get(..8).unwrap_or(&[]));
    let raw_piece_length = read_u32_le(data.get(8..12).unwrap_or(&[]));
    let base_layer = data.get(12).copied().unwrap_or(0);
    let proof_layers = data.get(13).copied().unwrap_or(0);
    let piece_shift = u32::from(data.get(14).copied().unwrap_or(0) % 11);
    let fp_idx = u32::from(data.get(15).copied().unwrap_or(0) % 16);
    let index = read_u32_le(data.get(16..20).unwrap_or(&[]));
    let length = read_u32_le(data.get(20..24).unwrap_or(&[]));

    let rest = data.get(24..).unwrap_or(&[]);
    let hashes: Vec<[u8; 32]> = rest.as_chunks::<32>().0.iter().copied().take(256).collect();

    let raw_query = Bep52HashQuery {
        base_layer,
        index,
        length,
        proof_layers,
    };

    // 1. Completely arbitrary coordinates (exercises pre-allocation bounds checks).
    let _ = validate_bep52_hash_request(raw_file_length, raw_piece_length, raw_query);
    let _ = build_bep52_hashes_proof(
        raw_file_length,
        raw_piece_length,
        &hashes,
        Some((fp_idx, &hashes)),
        raw_query,
    );
    let expected_root = hashes.first().copied().unwrap_or([0xAA_u8; 32]);
    let _ = verify_bep52_hashes_proof(
        &expected_root,
        raw_file_length,
        base_layer,
        index,
        length,
        proof_layers,
        &hashes,
    );

    // 2. Realistic power-of-2 piece lengths & bounded file lengths to exercise proof construction
    //    and cryptographic roundtrip verification (`build_bep52_hashes_proof` -> `verify_bep52_hashes_proof`).
    let valid_piece_len = 16_384_u32.checked_shl(piece_shift).unwrap_or(16_384);
    let bounded_file_len = (raw_file_length % (16 * 1024 * 1024)).max(1);
    let _ = validate_bep52_hash_request(bounded_file_len, valid_piece_len, raw_query);
    let _ = build_bep52_hashes_proof(bounded_file_len, valid_piece_len, &hashes, None, raw_query);
    let _ = build_bep52_hashes_proof(
        bounded_file_len,
        valid_piece_len,
        &hashes,
        Some((fp_idx, &hashes)),
        raw_query,
    );

    // 3. Consistent small Merkle tree roundtrip check.
    let small_piece_len = 32_768_u32; // 2 blocks per piece (piece_lvl = 1)
    let blocks_per_piece = 2_u32;
    let num_pieces = (hashes.len().clamp(2, 8)) as u32;
    let small_file_len = u64::from(num_pieces).saturating_mul(u64::from(small_piece_len));
    let piece_layer: Vec<[u8; 32]> = (0..num_pieces as usize)
        .map(|i| hashes.get(i).copied().unwrap_or([0x11_u8; 32]))
        .collect();
    if let Some(root) = merkle_root_from_piece_layer(&piece_layer, blocks_per_piece) {
        let piece_lvl = piece_layer_level(small_piece_len);
        let q_piece = Bep52HashQuery {
            base_layer: piece_lvl,
            index: 0,
            length: num_pieces.next_power_of_two().min(512),
            proof_layers: proof_layers % 4,
        };
        if let Some(proof) =
            build_bep52_hashes_proof(small_file_len, small_piece_len, &piece_layer, None, q_piece)
        {
            let _ = verify_bep52_hashes_proof(
                &root,
                small_file_len,
                q_piece.base_layer,
                q_piece.index,
                q_piece.length,
                q_piece.proof_layers,
                &proof,
            );
        }

        // Also test base_layer=0 leaf block proof construction with consistent piece node.
        let leaves = [
            hashes.first().copied().unwrap_or([0x22_u8; 32]),
            hashes.get(1).copied().unwrap_or([0x33_u8; 32]),
        ];
        if let Some(p0_hash) = merkle_root_from_nodes(&leaves, [0_u8; 32]) {
            let mut consistent_layer = piece_layer;
            if let Some(first) = consistent_layer.first_mut() {
                *first = p0_hash;
            }
            if let Some(consistent_root) =
                merkle_root_from_piece_layer(&consistent_layer, blocks_per_piece)
            {
                let q_leaf = Bep52HashQuery {
                    base_layer: 0,
                    index: 0,
                    length: 2,
                    proof_layers: (proof_layers % 4).max(1),
                };
                if let Some(proof) = build_bep52_hashes_proof(
                    small_file_len,
                    small_piece_len,
                    &consistent_layer,
                    Some((0, &leaves)),
                    q_leaf,
                ) {
                    let res = verify_bep52_hashes_proof(
                        &consistent_root,
                        small_file_len,
                        q_leaf.base_layer,
                        q_leaf.index,
                        q_leaf.length,
                        q_leaf.proof_layers,
                        &proof,
                    );
                    assert!(res.is_ok(), "consistent BEP 52 proof must verify: {res:?}");
                }
            }
        }
    }
});
