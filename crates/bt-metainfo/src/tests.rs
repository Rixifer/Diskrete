use std::collections::BTreeMap;

use bt_bencode::{BencodeError, BencodeValue, encode_value};
use bt_sim::{DeterministicRng, SimRng};
use sha1::{Digest as _, Sha1};

use super::*;
use crate::torrent::MAX_PIECES;

#[test]
fn truncated_v2_matches_prefix() {
    let mut raw = [0_u8; 32];
    for (idx, byte) in raw.iter_mut().enumerate() {
        *byte = idx as u8;
    }
    let v2 = InfoHashV2(raw);
    let trunc = v2.truncated_v1();
    assert_eq!(Some(trunc.0.as_slice()), raw.get(..20));

    let set = InfoHashSet::V2(v2);
    assert_eq!(set.v1(), None);
    assert_eq!(set.v2(), Some(v2));
    assert_eq!(set.primary_v1_or_truncated(), trunc);
}

// ---------------------------------------------------------------------------
// Helpers to build valid v1, v2, and hybrid torrents in tests
// ---------------------------------------------------------------------------

fn must_ok<T, E: core::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e:?}"),
    }
}

fn must_some<T>(opt: Option<T>, msg: &str) -> T {
    match opt {
        Some(v) => v,
        None => panic!("{msg}"),
    }
}

fn b_dict(entries: Vec<(&[u8], BencodeValue)>) -> BencodeValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_vec(), v);
    }
    BencodeValue::Dict(map)
}

fn make_v1_single_torrent(name: &[u8], payload: &[u8], piece_len: u32) -> Vec<u8> {
    let mut pieces = Vec::new();
    for chunk in payload.chunks(piece_len as usize) {
        let h: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&h);
    }
    let info = b_dict(vec![
        (b"length", BencodeValue::Int(payload.len() as i64)),
        (b"name", BencodeValue::Bytes(name.to_vec())),
        (b"piece length", BencodeValue::Int(i64::from(piece_len))),
        (b"pieces", BencodeValue::Bytes(pieces)),
    ]);
    let root = b_dict(vec![(b"info", info)]);
    encode_value(&root)
}

type V1FileSpec = (
    Vec<Vec<u8>>,
    u64,
    Option<&'static [u8]>,
    Option<Vec<Vec<u8>>>,
);

fn make_v1_multi_torrent(name: &[u8], files: Vec<V1FileSpec>, piece_len: u32) -> Vec<u8> {
    let mut total_len: u64 = 0;
    let mut file_vals = Vec::new();
    for (path, len, attr, sym) in files {
        total_len = total_len.saturating_add(len);
        let mut entries = vec![
            (b"length".as_slice(), BencodeValue::Int(len as i64)),
            (
                b"path".as_slice(),
                BencodeValue::List(path.into_iter().map(BencodeValue::Bytes).collect()),
            ),
        ];
        if let Some(a) = attr {
            entries.push((b"attr".as_slice(), BencodeValue::Bytes(a.to_vec())));
        }
        if let Some(s) = sym {
            entries.push((
                b"symlink path".as_slice(),
                BencodeValue::List(s.into_iter().map(BencodeValue::Bytes).collect()),
            ));
        }
        file_vals.push(b_dict(entries));
    }
    let num_pieces = if total_len == 0 {
        0
    } else {
        usize::try_from(total_len.div_ceil(u64::from(piece_len))).unwrap_or(0)
    };
    let pieces = vec![0xAB_u8; num_pieces.saturating_mul(20)];
    let info = b_dict(vec![
        (b"files", BencodeValue::List(file_vals)),
        (b"name", BencodeValue::Bytes(name.to_vec())),
        (b"piece length", BencodeValue::Int(i64::from(piece_len))),
        (b"pieces", BencodeValue::Bytes(pieces)),
    ]);
    let root = b_dict(vec![(b"info", info)]);
    encode_value(&root)
}

fn make_v2_torrent_with_data(
    name: &str,
    files: Vec<(&str, &[u8])>,
    piece_len: u32,
    include_piece_layers: bool,
) -> Vec<u8> {
    let mut tree_map = BTreeMap::new();
    let mut layers_map = BTreeMap::new();

    for (fname, data) in files {
        let mut leaf = BTreeMap::new();
        leaf.insert(b"length".to_vec(), BencodeValue::Int(data.len() as i64));
        if !data.is_empty() {
            let root = must_some(
                merkle_root_from_file_bytes(data),
                "non-empty file must yield root",
            );
            leaf.insert(b"pieces root".to_vec(), BencodeValue::Bytes(root.to_vec()));
            if include_piece_layers && data.len() > piece_len as usize {
                let layer = must_some(
                    compute_piece_layer(data, piece_len),
                    "file > piece_len must yield piece layer",
                );
                let mut flat = Vec::with_capacity(layer.len().saturating_mul(32));
                for h in layer {
                    flat.extend_from_slice(&h);
                }
                layers_map.insert(root.to_vec(), BencodeValue::Bytes(flat));
            }
        }
        let mut node = BTreeMap::new();
        node.insert(Vec::new(), BencodeValue::Dict(leaf));
        tree_map.insert(fname.as_bytes().to_vec(), BencodeValue::Dict(node));
    }

    let info = b_dict(vec![
        (b"file tree", BencodeValue::Dict(tree_map)),
        (b"meta version", BencodeValue::Int(2)),
        (b"name", BencodeValue::from_utf8(name)),
        (b"piece length", BencodeValue::Int(i64::from(piece_len))),
    ]);

    let mut root_entries = vec![(b"info".as_slice(), info)];
    if include_piece_layers && !layers_map.is_empty() {
        root_entries.push((b"piece layers".as_slice(), BencodeValue::Dict(layers_map)));
    }
    encode_value(&b_dict(root_entries))
}

fn make_prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Hostile filename & Unicode/BiDi/Windows-device sanitizer tests
// ---------------------------------------------------------------------------

#[test]
fn hostile_path_unicode_bidi_windows_devices_and_truncation() {
    let info_hash_hex = "0123456789abcdef0123456789abcdef01234567";

    // Traversal, separators, drive letters, trailing dots/spaces
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"..".as_slice(), b".".as_slice(), b"a/b\\c".as_slice()]),
            "traversal strip"
        ),
        vec!["a", "b", "c"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"C:\\evil\\file.txt".as_slice()]),
            "drive prefix"
        ),
        vec!["C_", "evil", "file.txt"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"/test1/sub".as_slice()]),
            "abs path"
        ),
        vec!["test1", "sub"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"abc...".as_slice()]),
            "trailing dots"
        ),
        vec!["abc"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"abc   ".as_slice()]),
            "trailing spaces"
        ),
        vec!["abc"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"a. . .".as_slice()]),
            "mixed dots spaces"
        ),
        vec!["a"]
    );
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"foo:bar:$DATA".as_slice()]),
            "ntfs ads"
        ),
        vec!["foo_bar_$DATA"]
    );

    // All 22 Windows reserved device names (bare, lowercase, with extensions, with trailing spaces)
    let reserved_22 = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    for dev in reserved_22 {
        assert!(is_windows_reserved_name(dev));
        let san = must_ok(sanitize_relative_path([dev.as_bytes()]), "reserved name");
        assert_eq!(san, vec![format!("_{dev}")]);

        let with_ext = format!("{}.txt", dev.to_ascii_lowercase());
        assert!(is_windows_reserved_name(&with_ext));
        let san_ext = must_ok(
            sanitize_relative_path([with_ext.as_bytes()]),
            "reserved with ext",
        );
        assert_eq!(san_ext, vec![format!("_{with_ext}")]);
    }
    assert_eq!(
        must_ok(
            sanitize_relative_path([b"con .txt".as_slice()]),
            "con space ext"
        ),
        vec!["_con .txt"]
    );

    // Overlong UTF-8 `.` bypasses (`\xc0\xae`, `\xe0\x80\xae`, `\xf0\x80\x80\xae`) & broken/5-byte UTF-8
    for overlong in [
        b"\xc0\xae\xc0\xae".as_slice(),
        b"\xe0\x80\xae\xe0\x80\xae".as_slice(),
        b"\xf0\x80\x80\xae\xf0\x80\x80\xae".as_slice(),
        b"\xf8\x88\x80\x80\x80".as_slice(),
        b"\xc3".as_slice(),
        b"\xe2\x82".as_slice(),
        b"\xed\x00\x80".as_slice(),
    ] {
        let res = must_ok(sanitize_relative_path([overlong]), "invalid utf8 fallback");
        let joined = res.join("/");
        assert!(!joined.contains('.'), "must never decode to '.': {joined}");
        assert!(core::str::from_utf8(joined.as_bytes()).is_ok());
    }

    // ALL Unicode BiDi/Trojan-Source controls (`U+200E/F`, `U+202A..=U+202E`, `U+2066..=U+2069`, `U+FEFF`)
    let hostile_bidi = "safe\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}\u{FEFF}_name.exe";
    assert_eq!(
        must_ok(
            sanitize_relative_path([hostile_bidi.as_bytes()]),
            "bidi strip"
        ),
        vec!["safe_name.exe"]
    );

    // >255-byte multi-byte UTF-8 filename truncation preserving extension without mid-codepoint split
    let long_utf8 = format!("{}.tar.gz", "é".repeat(160));
    let trunc = must_ok(sanitize_relative_path([long_utf8.as_bytes()]), "trunc");
    let comp = must_some(trunc.first(), "truncated component");
    assert!(comp.len() <= MAX_COMPONENT_BYTES);
    assert!(comp.ends_with(".tar.gz"));
    assert!(core::str::from_utf8(comp.as_bytes()).is_ok());

    // All-stripped `info.name` falls back to hex info-hash (`invalid_name2.torrent`)
    for empty_name in [
        b"..".as_slice(),
        b".".as_slice(),
        b"///".as_slice(),
        b"\x00\x08".as_slice(),
        b"...   ".as_slice(),
    ] {
        assert_eq!(
            sanitize_torrent_name(empty_name, info_hash_hex),
            info_hash_hex
        );
    }
    let bad_name_torrent = make_v1_single_torrent(b".././\x00", b"hello", 16_384);
    let parsed_bad = must_ok(parse_torrent(&bad_name_torrent), "fallback torrent");
    let expected_hex = must_some(
        parsed_bad
            .info_hashes
            .v1()
            .map(|h| crate::torrent::to_lower_hex(&h.0)),
        "v1 hex",
    );
    assert_eq!(parsed_bad.name, expected_hex);
    assert_eq!(
        parsed_bad.files.first().map(|f| &f.path),
        Some(&vec![expected_hex])
    );
}

#[test]
fn path_and_symlink_depth_100_vs_101_and_utf8_precedence() {
    let ok_100: Vec<&[u8]> = vec![b"dir"; 100];
    assert_eq!(
        must_ok(sanitize_relative_path(ok_100), "depth 100").len(),
        100
    );

    let err_101: Vec<&[u8]> = vec![b"dir"; 101];
    assert_eq!(
        sanitize_relative_path(err_101),
        Err(MetainfoError::PathDepthExceeded { limit: 100 })
    );

    // Symlink depth 100 accepted, 101 rejected, and escape rejected
    let sym_100: Vec<&[u8]> = vec![b"sub"; 100];
    assert_eq!(
        must_ok(sanitize_symlink_path(sym_100), "sym depth 100").len(),
        100
    );

    let sym_101: Vec<&[u8]> = vec![b"sub"; 101];
    assert_eq!(
        sanitize_symlink_path(sym_101),
        Err(MetainfoError::PathDepthExceeded { limit: 100 })
    );
    assert!(matches!(
        sanitize_symlink_path([b"..".as_slice(), b"etc".as_slice(), b"passwd".as_slice()]),
        Err(MetainfoError::UnsafePath(_))
    ));
    assert!(matches!(
        sanitize_symlink_path([b"/etc/passwd".as_slice()]),
        Err(MetainfoError::UnsafePath(_))
    ));

    // `path.utf-8` takes precedence over `path` even if `path` has 101 components!
    let deep_101_list = BencodeValue::List(vec![BencodeValue::from_utf8("d"); 101]);
    let short_utf8_list = BencodeValue::List(vec![BencodeValue::from_utf8("safe.txt")]);
    let file_entry = b_dict(vec![
        (b"length", BencodeValue::Int(4)),
        (b"path", deep_101_list),
        (b"path.utf-8", short_utf8_list),
    ]);
    let info = b_dict(vec![
        (b"files", BencodeValue::List(vec![file_entry])),
        (b"name", BencodeValue::from_utf8("root")),
        (b"piece length", BencodeValue::Int(16_384)),
        (b"pieces", BencodeValue::Bytes(vec![0_u8; 20])),
    ]);
    let torrent_bytes = encode_value(&b_dict(vec![(b"info", info)]));
    let parsed = must_ok(parse_torrent(&torrent_bytes), "utf8 precedence");
    assert_eq!(
        parsed.files.first().map(FileEntry::rel_path).as_deref(),
        Some("safe.txt")
    );
}

// ---------------------------------------------------------------------------
// Collision resolver & BEP 9 parity tests
// ---------------------------------------------------------------------------

#[test]
fn collision_resolver_all_cases_and_bep9_parity() {
    let nfc_name = "caf\u{00e9}.txt".as_bytes().to_vec();
    let nfd_name = "cafe\u{0301}.txt".as_bytes().to_vec();

    let files = vec![
        (vec![b"Temporary.txt".to_vec()], 10, None, None),
        (vec![b"temporary.txt".to_vec()], 10, None, None),
        (vec![nfc_name], 10, None, None),
        (vec![nfd_name], 10, None, None),
        (vec![b"test".to_vec(), b"a".to_vec()], 10, None, None),
        (
            vec![b"test".to_vec(), b"a".to_vec(), b"b".to_vec()],
            10,
            None,
            None,
        ),
        (
            vec![b"dir".to_vec(), b"X".to_vec(), b"y".to_vec()],
            10,
            None,
            None,
        ),
        (vec![b"dir".to_vec(), b"x".to_vec()], 10, None, None),
        (
            vec![b".pad".to_vec(), b"100".to_vec()],
            100,
            Some(b"p".as_slice()),
            None,
        ),
        (
            vec![b".pad".to_vec(), b"100".to_vec()],
            100,
            Some(b"p".as_slice()),
            None,
        ),
        (
            vec![b".pad".to_vec(), b"100".to_vec()],
            200,
            Some(b"p".as_slice()),
            None,
        ),
        (
            vec![b"pad_first.bin".to_vec()],
            50,
            Some(b"p".as_slice()),
            None,
        ),
        (vec![b"pad_first.bin".to_vec()], 50, None, None),
        (vec![b"norm_first.bin".to_vec()], 50, None, None),
        (
            vec![b"norm_first.bin".to_vec()],
            50,
            Some(b"p".as_slice()),
            None,
        ),
        (vec![b"paddir".to_vec()], 50, Some(b"p".as_slice()), None),
        (
            vec![b"paddir".to_vec(), b"child.bin".to_vec()],
            50,
            None,
            None,
        ),
    ];

    let torrent_bytes = make_v1_multi_torrent(b"collisions", files, 16_384);
    let from_file = must_ok(parse_torrent(&torrent_bytes), "parse collision torrent");
    let from_bep9 = must_ok(parse_info_bytes(&from_file.raw_info_bytes), "bep9 parity");

    assert_eq!(from_file.info_hashes, from_bep9.info_hashes);
    assert_eq!(from_file.name, from_bep9.name);
    assert_eq!(from_file.files, from_bep9.files);

    let paths: Vec<String> = from_file.files.iter().map(FileEntry::rel_path).collect();
    assert_eq!(paths.first().map(String::as_str), Some("Temporary.txt"));
    assert_eq!(paths.get(1).map(String::as_str), Some("temporary.1.txt"));
    assert_eq!(paths.get(2).map(String::as_str), Some("caf\u{00e9}.txt"));
    assert_eq!(paths.get(3).map(String::as_str), Some("cafe\u{0301}.1.txt"));
    assert_eq!(paths.get(4).map(String::as_str), Some("test/a.1"));
    assert_eq!(paths.get(5).map(String::as_str), Some("test/a/b"));
    assert_eq!(paths.get(6).map(String::as_str), Some("dir/X/y"));
    assert_eq!(paths.get(7).map(String::as_str), Some("dir/x.1"));
    assert_eq!(paths.get(8).map(String::as_str), Some(".pad/100"));
    assert_eq!(paths.get(9).map(String::as_str), Some(".pad/100"));
    assert_eq!(paths.get(10).map(String::as_str), Some(".pad/100.1"));
    assert_eq!(paths.get(11).map(String::as_str), Some("pad_first.bin"));
    assert_eq!(paths.get(12).map(String::as_str), Some("pad_first.1.bin"));
    assert_eq!(paths.get(13).map(String::as_str), Some("norm_first.bin"));
    assert_eq!(paths.get(14).map(String::as_str), Some("norm_first.1.bin"));
    assert_eq!(paths.get(15).map(String::as_str), Some("paddir.1"));
    assert_eq!(paths.get(16).map(String::as_str), Some("paddir/child.bin"));

    // Performance / non-O(N^2) collision DoS guard: 5,000 duplicate filenames resolve cleanly
    let flood_files: Vec<V1FileSpec> = (0..5_000)
        .map(|_| (vec![b"dup.txt".to_vec()], 1, None, None))
        .collect();
    let flood_torrent = make_v1_multi_torrent(b"flood", flood_files, 16_384);
    let parsed_flood = must_ok(parse_torrent(&flood_torrent), "5k collision flood");
    assert_eq!(parsed_flood.files.len(), 5_000);
    let unique_paths: std::collections::HashSet<String> =
        parsed_flood.files.iter().map(FileEntry::rel_path).collect();
    assert_eq!(unique_paths.len(), 5_000);
}

// ---------------------------------------------------------------------------
// BEP 52 v2 & hybrid validation matrix tests
// ---------------------------------------------------------------------------

#[test]
fn bep52_v2_and_hybrid_validation_matrix() {
    let data_a = make_prng_bytes(101, 40_000);
    let data_b = make_prng_bytes(202, 5_000);

    // 1. Valid pure v2 with piece layers + identical-file deduplication + BEP 9 parity
    let valid_v2 = make_v2_torrent_with_data(
        "v2-pack",
        vec![
            ("alpha.bin", &data_a),
            ("alpha_copy.bin", &data_a),
            ("small.bin", &data_b),
            ("empty.bin", b""),
        ],
        16_384,
        true,
    );
    let parsed_v2 = must_ok(parse_torrent(&valid_v2), "valid v2");
    assert_eq!(parsed_v2.version, TorrentVersion::V2);
    assert_eq!(parsed_v2.piece_layers.len(), 1);
    let bep9_v2 = must_ok(parse_info_bytes(&parsed_v2.raw_info_bytes), "v2 bep9");
    assert_eq!(parsed_v2.info_hashes, bep9_v2.info_hashes);
    assert_eq!(parsed_v2.files, bep9_v2.files);

    // 2. `.torrent` missing/incomplete `piece layers` must fail closed,
    //    while BEP 9 raw `info` bytes (`parse_info_bytes`) still parses without piece layers.
    let missing_layers_v2 =
        make_v2_torrent_with_data("v2-nolayer", vec![("alpha.bin", &data_a)], 16_384, false);
    assert!(matches!(
        parse_torrent(&missing_layers_v2),
        Err(MetainfoError::InvalidV2Layout(_))
    ));
    let parsed_magnet_info = must_ok(
        parse_info_bytes(&parsed_v2.raw_info_bytes),
        "v2 magnet info bytes allowed without piece layers",
    );
    assert!(parsed_magnet_info.piece_layers.is_empty());

    // 3. Valid hybrid torrent with BEP 47 pad alignment
    let root_a = must_some(merkle_root_from_file_bytes(&data_a), "root_a");
    let root_b = must_some(merkle_root_from_file_bytes(&data_b), "root_b");
    let pad_len = 16_384_usize.saturating_sub(data_a.len().rem_euclid(16_384));
    let mut padded_stream = data_a.clone();
    padded_stream.resize(data_a.len().saturating_add(pad_len), 0);
    padded_stream.extend_from_slice(&data_b);
    let mut v1_pieces = Vec::new();
    for chunk in padded_stream.chunks(16_384) {
        let h: [u8; 20] = Sha1::digest(chunk).into();
        v1_pieces.extend_from_slice(&h);
    }

    let hybrid_info = b_dict(vec![
        (
            b"file tree",
            b_dict(vec![
                (
                    b"alpha.bin",
                    b_dict(vec![(
                        b"",
                        b_dict(vec![
                            (b"length", BencodeValue::Int(data_a.len() as i64)),
                            (b"pieces root", BencodeValue::Bytes(root_a.to_vec())),
                        ]),
                    )]),
                ),
                (
                    b"small.bin",
                    b_dict(vec![(
                        b"",
                        b_dict(vec![
                            (b"length", BencodeValue::Int(data_b.len() as i64)),
                            (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                        ]),
                    )]),
                ),
            ]),
        ),
        (
            b"files",
            BencodeValue::List(vec![
                b_dict(vec![
                    (b"length", BencodeValue::Int(data_a.len() as i64)),
                    (
                        b"path",
                        BencodeValue::List(vec![BencodeValue::from_utf8("alpha.bin")]),
                    ),
                ]),
                b_dict(vec![
                    (b"attr", BencodeValue::from_utf8("p")),
                    (b"length", BencodeValue::Int(pad_len as i64)),
                    (
                        b"path",
                        BencodeValue::List(vec![
                            BencodeValue::from_utf8(".pad"),
                            BencodeValue::from_utf8(&pad_len.to_string()),
                        ]),
                    ),
                ]),
                b_dict(vec![
                    (b"length", BencodeValue::Int(data_b.len() as i64)),
                    (
                        b"path",
                        BencodeValue::List(vec![BencodeValue::from_utf8("small.bin")]),
                    ),
                ]),
            ]),
        ),
        (b"meta version", BencodeValue::Int(2)),
        (b"name", BencodeValue::from_utf8("hybrid-pack")),
        (b"piece length", BencodeValue::Int(16_384)),
        (b"pieces", BencodeValue::Bytes(v1_pieces)),
    ]);
    let mut layer_a = Vec::new();
    for chunk in data_a.chunks(16_384) {
        let piece_h: [u8; 32] = sha2::Sha256::digest(chunk).into();
        layer_a.extend_from_slice(&piece_h);
    }
    let hybrid_torrent = encode_value(&b_dict(vec![
        (b"info", hybrid_info),
        (
            b"piece layers",
            b_dict(vec![(&root_a, BencodeValue::Bytes(layer_a))]),
        ),
    ]));
    let parsed_hybrid = must_ok(parse_torrent(&hybrid_torrent), "valid hybrid");
    assert_eq!(parsed_hybrid.version, TorrentVersion::Hybrid);
    assert!(parsed_hybrid.info_hashes.v1().is_some());
    assert!(parsed_hybrid.info_hashes.v2().is_some());
    assert_eq!(parsed_hybrid.real_files().count(), 2);

    // 4. Invalid v2 / hybrid matrix
    let non_pow2 = make_v2_torrent_with_data("bad", vec![("a.bin", &data_b)], 24_576, false);
    assert!(matches!(
        parse_torrent(&non_pow2),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let small_pl = make_v2_torrent_with_data("bad", vec![("a.bin", &data_b)], 8_192, false);
    assert!(matches!(
        parse_torrent(&small_pl),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let zero_root_torrent = encode_value(&b_dict(vec![(
        b"info",
        b_dict(vec![
            (
                b"file tree",
                b_dict(vec![(
                    b"a.bin",
                    b_dict(vec![(
                        b"",
                        b_dict(vec![
                            (b"length", BencodeValue::Int(100)),
                            (b"pieces root", BencodeValue::Bytes(vec![0_u8; 32])),
                        ]),
                    )]),
                )]),
            ),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("bad")),
            (b"piece length", BencodeValue::Int(16_384)),
        ]),
    )]));
    assert!(matches!(
        parse_torrent(&zero_root_torrent),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let bad_layer = encode_value(&b_dict(vec![
        (
            b"info",
            b_dict(vec![
                (
                    b"file tree",
                    b_dict(vec![(
                        b"alpha.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(data_a.len() as i64)),
                                (b"pieces root", BencodeValue::Bytes(root_a.to_vec())),
                            ]),
                        )]),
                    )]),
                ),
                (b"meta version", BencodeValue::Int(2)),
                (b"name", BencodeValue::from_utf8("bad-layer")),
                (b"piece length", BencodeValue::Int(16_384)),
            ]),
        ),
        (
            b"piece layers",
            b_dict(vec![(
                root_a.as_slice(),
                BencodeValue::Bytes(vec![0xFF_u8; 96]),
            )]),
        ),
    ]));
    assert!(matches!(
        parse_torrent(&bad_layer),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let unknown_layer = encode_value(&b_dict(vec![
        (
            b"info",
            b_dict(vec![
                (
                    b"file tree",
                    b_dict(vec![(
                        b"small.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(data_b.len() as i64)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    )]),
                ),
                (b"meta version", BencodeValue::Int(2)),
                (b"name", BencodeValue::from_utf8("unknown-layer")),
                (b"piece length", BencodeValue::Int(16_384)),
            ]),
        ),
        (
            b"piece layers",
            b_dict(vec![(
                root_b.as_slice(),
                BencodeValue::Bytes(vec![1_u8; 32]),
            )]),
        ),
    ]));
    assert!(matches!(
        parse_torrent(&unknown_layer),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let dup_root_diff_len = encode_value(&b_dict(vec![(
        b"info",
        b_dict(vec![
            (
                b"file tree",
                b_dict(vec![
                    (
                        b"f1.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(100)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    ),
                    (
                        b"f2.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(200)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    ),
                ]),
            ),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("dup")),
            (b"piece length", BencodeValue::Int(16_384)),
        ]),
    )]));
    assert!(matches!(
        parse_torrent(&dup_root_diff_len),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let leaf_plus_sibling = encode_value(&b_dict(vec![(
        b"info",
        b_dict(vec![
            (
                b"file tree",
                b_dict(vec![(
                    b"collide",
                    b_dict(vec![
                        (
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(data_b.len() as i64)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        ),
                        (
                            b"child.bin",
                            b_dict(vec![(
                                b"",
                                b_dict(vec![
                                    (b"length", BencodeValue::Int(data_b.len() as i64)),
                                    (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                                ]),
                            )]),
                        ),
                    ]),
                )]),
            ),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("collide")),
            (b"piece length", BencodeValue::Int(16_384)),
        ]),
    )]));
    assert!(matches!(
        parse_torrent(&leaf_plus_sibling),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let overflow_v2 = encode_value(&b_dict(vec![(
        b"info",
        b_dict(vec![
            (
                b"file tree",
                b_dict(vec![
                    (
                        b"big1.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(i64::MAX)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    ),
                    (
                        b"big2.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(1)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    ),
                ]),
            ),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("overflow")),
            (b"piece length", BencodeValue::Int(16_384)),
        ]),
    )]));
    assert!(matches!(
        parse_torrent(&overflow_v2),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let bad_hybrid = encode_value(&b_dict(vec![(
        b"info",
        b_dict(vec![
            (
                b"file tree",
                b_dict(vec![
                    (
                        b"alpha.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(data_a.len() as i64)),
                                (b"pieces root", BencodeValue::Bytes(root_a.to_vec())),
                            ]),
                        )]),
                    ),
                    (
                        b"small.bin",
                        b_dict(vec![(
                            b"",
                            b_dict(vec![
                                (b"length", BencodeValue::Int(data_b.len() as i64)),
                                (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                            ]),
                        )]),
                    ),
                ]),
            ),
            (
                b"files",
                BencodeValue::List(vec![
                    b_dict(vec![
                        (b"length", BencodeValue::Int(data_a.len() as i64)),
                        (
                            b"path",
                            BencodeValue::List(vec![BencodeValue::from_utf8("alpha.bin")]),
                        ),
                    ]),
                    b_dict(vec![
                        (b"length", BencodeValue::Int(data_b.len() as i64)),
                        (
                            b"path",
                            BencodeValue::List(vec![BencodeValue::from_utf8("small.bin")]),
                        ),
                    ]),
                ]),
            ),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("bad-hybrid")),
            (b"piece length", BencodeValue::Int(16_384)),
            (b"pieces", BencodeValue::Bytes(vec![0_u8; 60])),
        ]),
    )]));
    assert!(matches!(
        parse_torrent(&bad_hybrid),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let unsorted_v2 = b"d12:piece layersde4:infod9:file treed5:a.bind0:d6:lengthi10e11:pieces root32:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaeee12:meta versioni2e4:name1:a12:piece lengthi16384eee";
    assert!(matches!(
        parse_torrent(unsorted_v2),
        Err(MetainfoError::Bencode(BencodeError::UnsortedDictKeys))
    ));

    // (j) Valid single-file hybrid & invalid single-file hybrid mismatch
    let single_hybrid_info = b_dict(vec![
        (
            b"file tree",
            b_dict(vec![(
                b"single.bin",
                b_dict(vec![(
                    b"",
                    b_dict(vec![
                        (b"length", BencodeValue::Int(data_b.len() as i64)),
                        (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                    ]),
                )]),
            )]),
        ),
        (b"length", BencodeValue::Int(data_b.len() as i64)),
        (b"meta version", BencodeValue::Int(2)),
        (b"name", BencodeValue::from_utf8("single.bin")),
        (b"piece length", BencodeValue::Int(16_384)),
        (
            b"pieces",
            BencodeValue::Bytes(Sha1::digest(&data_b).to_vec()),
        ),
    ]);
    let single_hybrid = encode_value(&b_dict(vec![(b"info", single_hybrid_info)]));
    let parsed_sh = must_ok(parse_torrent(&single_hybrid), "single-file hybrid");
    assert_eq!(parsed_sh.version, TorrentVersion::Hybrid);
    assert!(parsed_sh.is_single_file);

    // (k) BEP 52 v2 symlink depth 100 vs 101 & forbidden pad/pieces-root on zero-len/symlink
    let mk_v2_symlink_torrent = |sym_depth: usize, extra_pad: bool| {
        let sym_list = BencodeValue::List(vec![BencodeValue::from_utf8("s"); sym_depth]);
        let mut leaf = BTreeMap::new();
        leaf.insert(
            b"attr".to_vec(),
            BencodeValue::from_utf8(if extra_pad { "p" } else { "l" }),
        );
        if extra_pad {
            leaf.insert(b"length".to_vec(), BencodeValue::Int(16));
        } else {
            leaf.insert(b"symlink path".to_vec(), sym_list);
        }
        let mut node = BTreeMap::new();
        node.insert(Vec::new(), BencodeValue::Dict(leaf));
        let mut tree = BTreeMap::new();
        tree.insert(b"link".to_vec(), BencodeValue::Dict(node));
        let info = b_dict(vec![
            (b"file tree", BencodeValue::Dict(tree)),
            (b"meta version", BencodeValue::Int(2)),
            (b"name", BencodeValue::from_utf8("sym-v2")),
            (b"piece length", BencodeValue::Int(16_384)),
        ]);
        encode_value(&b_dict(vec![(b"info", info)]))
    };
    let ok_v2_sym = must_ok(
        parse_torrent(&mk_v2_symlink_torrent(100, false)),
        "v2 symlink depth 100",
    );
    assert!(ok_v2_sym.files.first().is_some_and(FileEntry::is_symlink));
    assert_eq!(
        parse_torrent(&mk_v2_symlink_torrent(101, false)),
        Err(MetainfoError::PathDepthExceeded { limit: 100 })
    );
    assert!(matches!(
        parse_torrent(&mk_v2_symlink_torrent(1, true)),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    // (l) BEP 47 virtual pad span mapping (`v1_piece_spans`)
    let pad_spans = parsed_hybrid.v1_piece_spans(2);
    assert!(
        pad_spans
            .iter()
            .any(|s| matches!(s, PieceSpan::VirtualZeroPad { .. }))
    );
    assert!(
        pad_spans
            .iter()
            .any(|s| matches!(s, PieceSpan::FileSlice { .. }))
    );
}

#[test]
fn benc_tracker_url_filtering_and_web_seeds() {
    let info = b_dict(vec![
        (b"length", BencodeValue::Int(10)),
        (b"name", BencodeValue::from_utf8("file.bin")),
        (b"piece length", BencodeValue::Int(16_384)),
        (b"pieces", BencodeValue::Bytes(vec![0_u8; 20])),
    ]);
    let root = b_dict(vec![
        (
            b"announce-list",
            BencodeValue::List(vec![
                BencodeValue::List(vec![
                    BencodeValue::from_utf8("  HTTPS://tracker.example/announce  "),
                    BencodeValue::from_utf8("ftp://bad.example/file"),
                    BencodeValue::from_utf8("httpfoo://bad.example/announce"),
                ]),
                BencodeValue::List(vec![
                    BencodeValue::from_utf8("udp://tracker.example:6969/announce"),
                    BencodeValue::from_utf8("HTTPS://tracker.example/announce"),
                ]),
            ]),
        ),
        (
            b"httpseeds",
            BencodeValue::from_utf8("http://seed.example/get"),
        ),
        (b"info", info),
        (
            b"url-list",
            BencodeValue::List(vec![
                BencodeValue::from_utf8("https://cdn.example/files/"),
                BencodeValue::from_utf8("https://cdn.example/files/"),
                BencodeValue::from_utf8("ftp://cdn.example/files/"),
            ]),
        ),
    ]);
    let parsed = must_ok(parse_torrent(&encode_value(&root)), "tracker filtering");
    assert_eq!(
        parsed.tracker_tiers,
        vec![
            vec!["HTTPS://tracker.example/announce".to_owned()],
            vec!["udp://tracker.example:6969/announce".to_owned()],
        ]
    );
    assert_eq!(parsed.web_seeds, vec!["https://cdn.example/files/"]);
    assert_eq!(parsed.http_seeds, vec!["http://seed.example/get"]);
}

// ---------------------------------------------------------------------------
// Magnet URI parser, escaping, schemes, bounded `so=`, round-trip tests
// ---------------------------------------------------------------------------

#[test]
fn mag_01_magnet_parser_escaping_schemes_and_bounded_so() {
    let hex_v1 = "0123456789abcdef0123456789abcdef01234567";
    let hex_v2 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let uri = format!(
        "magnet:?\"foo=bar&XT=urn%3Abtih%3A0123456789abcdef0123456789abcdef0123456%37\
         &xt=urn:btmh:1220{hex_v2}&xt=urn:ed2k:1234&dN=My%20File%20%E6%9D%B1%E4%BA%AC\
         &Tr=HTTP://a.example/ann&tr=ftp://bad.example/x&tr=wss://bad.example/x\
         &tr=httpabc://bad.example/x&tr=udpabc://bad.example/x&tr=&tr.1=udp://b.example:6969\
         &Ws=https://seed.example/f&ws=ftp://bad/f&x.pe=[::1]:45&x.pe=invalid_ip\
         &dht=router.example:6881&so=2-4,3-5,6-8,7-4,100000000,0-100000000,-4,3-,a,,1,\"1,2\""
    );
    let parsed = must_ok(parse_magnet_uri(&uri), "complex magnet");
    assert!(matches!(parsed.info_hashes, InfoHashSet::Hybrid { .. }));
    assert_eq!(parsed.display_name.as_deref(), Some("My File 東京"));
    assert_eq!(
        parsed.tracker_tiers,
        vec![
            vec!["HTTP://a.example/ann".to_owned()],
            vec!["udp://b.example:6969".to_owned()],
        ]
    );
    assert_eq!(parsed.web_seeds, vec!["https://seed.example/f"]);
    let expected_peer: std::net::SocketAddr = must_ok("[::1]:45".parse(), "ipv6 sock");
    assert_eq!(parsed.peers, vec![expected_peer]);
    assert_eq!(parsed.dht_nodes, vec!["router.example:6881"]);
    assert_eq!(parsed.select_only, vec![1..=8]);
    assert_eq!(parsed.select_only_string(), "1-8");
    assert!(parsed.is_file_selected(5));
    assert!(!parsed.is_file_selected(9));

    let rendered = make_magnet_uri(&parsed);
    let reparsed = must_ok(parse_magnet_uri(&rendered), "roundtrip magnet");
    assert_eq!(parsed, reparsed);

    let b32_upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let b32_lower = "abcdefghijklmnopqrstuvwxyz234567";
    let m_u = must_ok(
        parse_magnet_uri(&format!("magnet:?xt=urn:btih:{b32_upper}")),
        "b32 upper",
    );
    let m_l = must_ok(
        parse_magnet_uri(&format!("magnet:?xt=urn:btih:{b32_lower}")),
        "b32 lower",
    );
    assert_eq!(m_u.info_hashes, m_l.info_hashes);

    let conflict = format!(
        "magnet:?xt=urn:btih:{hex_v1}&xt=urn:btih:ffffffffffffffffffffffffffffffffffffffff"
    );
    assert!(matches!(
        parse_magnet_uri(&conflict),
        Err(MetainfoError::InvalidMagnet(_))
    ));

    let conflict_v2 = format!(
        "magnet:?xt=urn:btmh:1220{hex_v2}&xt=urn:btmh:1220bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert!(matches!(
        parse_magnet_uri(&conflict_v2),
        Err(MetainfoError::InvalidMagnet(_))
    ));

    for bad in [
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\n".to_owned(),
        "magnet:?xt=urn:btih:ABCDEFGHIJKLMNOPQRSTUVWXYZ018923".to_owned(),
        "magnet:?xt=urn:btih:ABCDEFGHIJKLMNOPQRSTUVWXYZ23456=".to_owned(),
        format!("magnet:?xt=urn:btmh:1221{hex_v2}"),
        format!("magnet:?xt=urn:btih:{hex_v1}&tr=http://a.com/%%3A"),
        format!("magnet:?xt=urn:btih:{hex_v1}&dn=bad%00name"),
        format!("magnet:?xt=urn:btih:{hex_v1}&ws=http://a.com/%00"),
        format!("magnet:?xt=urn:btih: {hex_v1}"),
        "magnet:?dn=nohash".to_owned(),
    ] {
        assert!(
            matches!(parse_magnet_uri(&bad), Err(MetainfoError::InvalidMagnet(_))),
            "expected failure for {bad:?}"
        );
    }
    assert!(matches!(
        parse_magnet_uri(&format!(
            "magnet:?xt=urn:btih:{hex_v1}&tr=http://a.com/%\u{00f7}"
        )),
        Err(MetainfoError::InvalidMagnet(_))
    ));

    let big = MagnetUri {
        info_hashes: InfoHashSet::V1(InfoHashV1([0x42; 20])),
        display_name: Some("long_name_".repeat(50)),
        tracker_tiers: vec![
            (0..28)
                .map(|i| format!("https://tr{i}.example/announce"))
                .collect(),
        ],
        web_seeds: Vec::new(),
        select_only: vec![0..=0, 10..=20],
        peers: Vec::new(),
        dht_nodes: Vec::new(),
    };
    let big_uri = make_magnet_uri(&big);
    let big_reparsed = must_ok(parse_magnet_uri(&big_uri), "big magnet");
    assert_eq!(big_reparsed, big);
}

#[test]
fn deterministic_prng_metainfo_and_magnet_fuzz_stress() {
    let mut rng = SimRng::from_seed(0xAA11_BB22_CC33_DD44);
    let sample_torrent =
        make_v2_torrent_with_data("seed", vec![("file.bin", b"hello world")], 16_384, true);
    let sample_magnet =
        b"magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=test&so=1-3";

    let mut buf = Vec::new();
    for iter in 0..10_000_u32 {
        buf.clear();
        if iter.rem_euclid(2) == 0 {
            let base = if iter.rem_euclid(4) == 0 {
                sample_torrent.as_slice()
            } else {
                sample_magnet.as_slice()
            };
            buf.extend_from_slice(base);
            let flips = rng.next_u32().rem_euclid(4).saturating_add(1);
            for _ in 0..flips {
                if !buf.is_empty() {
                    let idx = usize::try_from(rng.gen_range_u64(buf.len() as u64)).unwrap_or(0);
                    if let Some(slot) = buf.get_mut(idx) {
                        *slot = (rng.next_u32() & 0xff) as u8;
                    }
                }
            }
        } else {
            let len = usize::try_from(rng.gen_range_u64(256)).unwrap_or(0);
            buf.resize(len, 0);
            rng.fill_bytes(&mut buf);
        }

        let _ = parse_torrent(&buf);
        let _ = parse_info_bytes(&buf);
        if let Ok(s) = core::str::from_utf8(&buf)
            && let Ok(m) = parse_magnet_uri(s)
        {
            let rt = make_magnet_uri(&m);
            assert_eq!(parse_magnet_uri(&rt), Ok(m));
        }
    }
}

#[test]
fn sec02_v2_oom_piece_count_rejected_before_allocation() {
    let huge_len = (MAX_PIECES + 1).saturating_mul(16_384);
    let root = [0xAB_u8; 32];
    let info = b_dict(vec![
        (
            b"file tree",
            b_dict(vec![(
                b"huge.bin",
                b_dict(vec![(
                    b"",
                    b_dict(vec![
                        (b"length", BencodeValue::Int(huge_len as i64)),
                        (b"pieces root", BencodeValue::Bytes(root.to_vec())),
                    ]),
                )]),
            )]),
        ),
        (b"meta version", BencodeValue::Int(2)),
        (b"name", BencodeValue::Bytes(b"v2-oom-bomb".to_vec())),
        (b"piece length", BencodeValue::Int(16_384)),
    ]);
    let raw_info = encode_value(&info);
    assert!(raw_info.len() < 200, "crafted bomb info should be tiny");
    assert!(matches!(
        parse_info_bytes(&raw_info),
        Err(MetainfoError::InvalidV2Layout(_))
    ));

    let torrent = encode_value(&b_dict(vec![
        (b"info", info),
        (b"piece layers", b_dict(vec![])),
    ]));
    assert!(matches!(
        parse_torrent(&torrent),
        Err(MetainfoError::InvalidV2Layout(_))
    ));
}

#[test]
fn sec13_incomplete_piece_layers_rejected_in_torrent() {
    let data_a = make_prng_bytes(303, 40_000);
    let data_b = make_prng_bytes(404, 48_000);
    let root_a = must_some(merkle_root_from_file_bytes(&data_a), "root_a");
    let root_b = must_some(merkle_root_from_file_bytes(&data_b), "root_b");
    assert_ne!(root_a, root_b);
    let info = b_dict(vec![
        (
            b"file tree",
            b_dict(vec![
                (
                    b"a.bin",
                    b_dict(vec![(
                        b"",
                        b_dict(vec![
                            (b"length", BencodeValue::Int(data_a.len() as i64)),
                            (b"pieces root", BencodeValue::Bytes(root_a.to_vec())),
                        ]),
                    )]),
                ),
                (
                    b"b.bin",
                    b_dict(vec![(
                        b"",
                        b_dict(vec![
                            (b"length", BencodeValue::Int(data_b.len() as i64)),
                            (b"pieces root", BencodeValue::Bytes(root_b.to_vec())),
                        ]),
                    )]),
                ),
            ]),
        ),
        (b"meta version", BencodeValue::Int(2)),
        (b"name", BencodeValue::Bytes(b"two-files".to_vec())),
        (b"piece length", BencodeValue::Int(16_384)),
    ]);
    // Include piece layer only for `a.bin`, omitting `b.bin`.
    let mut layer_a = Vec::new();
    for chunk in data_a.chunks(16_384) {
        let leaf_hashes: Vec<[u8; 32]> = chunk
            .chunks(16_384)
            .map(|blk| sha2::Sha256::digest(blk).into())
            .collect();
        layer_a.extend_from_slice(must_some(leaf_hashes.first(), "leaf").as_slice());
    }
    let incomplete_torrent = encode_value(&b_dict(vec![
        (b"info", info),
        (
            b"piece layers",
            b_dict(vec![(&root_a, BencodeValue::Bytes(layer_a))]),
        ),
    ]));
    assert!(matches!(
        parse_torrent(&incomplete_torrent),
        Err(MetainfoError::InvalidV2Layout(_))
    ));
}

#[test]
fn magnet_export_strips_passkeyed_trackers_by_default_and_warns_on_public_passkey_torrents() {
    let passkey_hex = "0123456789abcdef0123456789abcdef";
    let magnet = MagnetUri {
        info_hashes: InfoHashSet::V1(InfoHashV1([0x33_u8; 20])),
        display_name: Some("Privateish Release".to_owned()),
        tracker_tiers: vec![
            vec![
                format!("https://priv.example/announce?passkey={passkey_hex}"),
                format!("https://priv2.example/announce?key={passkey_hex}"),
                format!("https://priv3.example/announce?authkey={passkey_hex}"),
                format!("https://priv4.example/announce?token={passkey_hex}"),
                format!("https://priv5.example/announce?pid={passkey_hex}"),
            ],
            vec![
                format!("https://priv6.example/{passkey_hex}/announce"),
                format!("https://priv7.example/announce/{passkey_hex}"),
                "https://user:secret@priv8.example/announce".to_owned(),
            ],
            vec![
                "http://tracker.opentrackr.org:1337/announce".to_owned(),
                "udp://public.tracker.example:6969/announce".to_owned(),
            ],
        ],
        web_seeds: Vec::new(),
        select_only: Vec::new(),
        peers: Vec::new(),
        dht_nodes: Vec::new(),
    };

    let exported = make_magnet_uri(&magnet);
    let parsed_exported = must_ok(parse_magnet_uri(&exported), "parse stripped magnet");
    assert_eq!(
        parsed_exported.tracker_tiers,
        vec![vec![
            "http://tracker.opentrackr.org:1337/announce".to_owned(),
            "udp://public.tracker.example:6969/announce".to_owned(),
        ]]
    );
    assert!(!exported.contains(passkey_hex));
    assert!(!exported.contains("secret"));

    // Explicit opt-in retains them when needed internally.
    let exported_full = make_magnet_uri_with_options(&magnet, true);
    let parsed_full = must_ok(parse_magnet_uri(&exported_full), "parse full magnet");
    assert_eq!(parsed_full.tracker_tiers.len(), 3);

    // Warning helper fires on private=0 when all trackers look passkeyed.
    let passkey_only_tiers = vec![vec![
        format!("https://priv.example/announce?passkey={passkey_hex}"),
        format!("https://priv2.example/{passkey_hex}/announce"),
    ]];
    assert!(has_public_passkeyed_trackers_warning(
        false,
        &passkey_only_tiers
    ));
    // Silent on private=1.
    assert!(!has_public_passkeyed_trackers_warning(
        true,
        &passkey_only_tiers
    ));
    // Silent on public non-passkey trackers or mixed trackers or empty.
    assert!(!has_public_passkeyed_trackers_warning(
        false,
        &[vec![
            "udp://public.tracker.example:6969/announce".to_owned()
        ]]
    ));
    assert!(!has_public_passkeyed_trackers_warning(
        false,
        &[vec![
            format!("https://priv.example/announce?passkey={passkey_hex}"),
            "udp://public.tracker.example:6969/announce".to_owned(),
        ]]
    ));
    assert!(!has_public_passkeyed_trackers_warning(false, &[]));

    // End-to-end TorrentMetainfo::public_passkeyed_trackers_warning check.
    let info_val = b_dict(vec![
        (b"length", BencodeValue::Int(16_384)),
        (b"name", BencodeValue::Bytes(b"warn.bin".to_vec())),
        (b"piece length", BencodeValue::Int(16_384)),
        (b"pieces", BencodeValue::Bytes(vec![0x11_u8; 20])),
    ]);
    let raw_pub_passkey = encode_value(&b_dict(vec![
        (
            b"announce",
            BencodeValue::Bytes(
                format!("https://priv.example/{passkey_hex}/announce").into_bytes(),
            ),
        ),
        (b"info", info_val),
    ]));
    let meta_pub = must_ok(parse_torrent(&raw_pub_passkey), "parse pub passkey torrent");
    assert!(!meta_pub.is_private);
    assert!(meta_pub.public_passkeyed_trackers_warning().is_some());
    let exported_from_meta = make_magnet_from_metainfo(&meta_pub);
    assert!(!exported_from_meta.contains(passkey_hex));
}

#[test]
fn persistable_magnet_uri_strips_every_tracker_and_web_seed_but_keeps_identity() {
    // SECURITY: The magnet URI persisted in plaintext state must never carry `tr=`
    // (passkeyed or not) or `ws=` (tokenized web seeds); only non-secret parameters survive.
    let uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\
               &dn=Persist%20Me\
               &tr=https%3A%2F%2Ftracker.private.test%2Fannounce%3Fpasskey%3DPASSKEY_TEST_AAA\
               &tr=udp%3A%2F%2Fopen.tracker.test%3A1337%2Fannounce\
               &tr.1=https%3A%2F%2Ftier1.private.test%2FPASSKEY_TEST_BBB_0123456789abcdef%2Fannounce\
               &ws=https%3A%2F%2Fcdn.private.test%2Ffiles%2F%3Ftoken%3DWSTOKEN_TEST_CCC\
               &so=0,2-4\
               &x.pe=203.0.113.9%3A6881\
               &dht=router.example.org%3A6881";
    let magnet = must_ok(parse_magnet_uri(uri), "parse persistable source magnet");
    assert_eq!(magnet.tracker_tiers.len(), 2);
    assert_eq!(magnet.web_seeds.len(), 1);

    let persisted = make_persistable_magnet_uri(&magnet);
    for forbidden in [
        "tr=",
        "tr.1=",
        "ws=",
        "PASSKEY_TEST_AAA",
        "PASSKEY_TEST_BBB",
        "WSTOKEN_TEST_CCC",
        "tracker.private.test",
        "open.tracker.test",
        "cdn.private.test",
    ] {
        assert!(
            !persisted.contains(forbidden),
            "persisted magnet must not contain {forbidden:?}: {persisted}"
        );
    }
    assert!(persisted.contains("xt=urn:btih:0123456789abcdef0123456789abcdef01234567"));
    assert!(persisted.contains("dn=Persist%20Me"));
    assert!(persisted.contains("so=0,2-4"));
    assert!(persisted.contains("x.pe=203.0.113.9%3A6881"));
    assert!(persisted.contains("dht=router.example.org%3A6881"));

    // Round trip: identity, name, selection, peers, and DHT nodes survive; secrets do not.
    let reparsed = must_ok(parse_magnet_uri(&persisted), "reparse persisted magnet");
    assert_eq!(reparsed.info_hashes, magnet.info_hashes);
    assert_eq!(reparsed.display_name, magnet.display_name);
    assert_eq!(reparsed.select_only, magnet.select_only);
    assert_eq!(reparsed.peers, magnet.peers);
    assert_eq!(reparsed.dht_nodes, magnet.dht_nodes);
    assert!(reparsed.tracker_tiers.is_empty());
    assert!(reparsed.web_seeds.is_empty());

    // The user-facing exporters are unchanged: full export keeps trackers and web seeds.
    let exported_full = make_magnet_uri_with_options(&magnet, true);
    assert!(exported_full.contains("PASSKEY_TEST_AAA"));
    assert!(exported_full.contains("ws="));
    let exported_default = make_magnet_uri(&magnet);
    assert!(!exported_default.contains("PASSKEY_TEST_AAA"));
    assert!(exported_default.contains("open.tracker.test"));
}

#[test]
fn v1_torrent_tolerates_outer_trailing_bytes_while_v2_and_bep9_stay_strict() {
    let info_v1 = b_dict(vec![
        (b"length", BencodeValue::Int(16_384)),
        (b"name", BencodeValue::Bytes(b"trailing-ok.bin".to_vec())),
        (b"piece length", BencodeValue::Int(16_384)),
        (b"pieces", BencodeValue::Bytes(vec![0xAB_u8; 20])),
    ]);
    let raw_v1 = encode_value(&b_dict(vec![(b"info", info_v1.clone())]));
    let baseline = must_ok(parse_torrent(&raw_v1), "baseline v1 parse");

    for suffix in [b"\r\n".as_slice(), b"\0\0\0", b"# trailing comment"] {
        let mut padded = raw_v1.clone();
        padded.extend_from_slice(suffix);
        let parsed = must_ok(
            parse_torrent(&padded),
            "v1 torrent with outer trailing bytes must parse",
        );
        assert_eq!(parsed.info_hashes, baseline.info_hashes);
        assert_eq!(parsed.files, baseline.files);
    }

    // Raw BEP 9 info dictionary rejects trailing bytes.
    let raw_info = encode_value(&info_v1);
    let mut padded_info = raw_info;
    padded_info.extend_from_slice(b"\n");
    assert!(matches!(
        parse_info_bytes(&padded_info),
        Err(MetainfoError::Bencode(
            bt_bencode::BencodeError::TrailingBytes
        ))
    ));

    // BEP 52 v2 and hybrid torrents still enforce strict whole-file canonical framing.
    let data = vec![0x5A_u8; 8_192];
    for is_hybrid in [false, true] {
        let raw_v2 =
            make_v2_torrent_with_data("strict-v2", vec![("small.bin", &data)], 16_384, is_hybrid);
        let _ = must_ok(parse_torrent(&raw_v2), "baseline v2/hybrid parse");
        let mut padded_v2 = raw_v2;
        padded_v2.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_torrent(&padded_v2),
            Err(MetainfoError::Bencode(
                bt_bencode::BencodeError::TrailingBytes
            ))
        ));
    }
}

#[test]
fn redact_tracker_url_passkey_masks_credentials_and_preserves_host() {
    assert_eq!(
        crate::redact_tracker_url_passkey("https://alice:topsecret@tracker.example:8443/announce"),
        "https://<redacted>@tracker.example:8443/announce"
    );
    assert_eq!(
        crate::redact_tracker_url_passkey(
            "https://tracker.example/0123456789abcdef0123456789abcdef/announce?passkey=mysecret123&fmt=compact"
        ),
        "https://tracker.example/<redacted>/announce?passkey=<redacted>&fmt=compact"
    );
    assert_eq!(
        crate::redact_tracker_url_passkey("https://tracker.example/passkey/secret999/announce"),
        "https://tracker.example/passkey/<redacted>/announce"
    );
    assert_eq!(
        crate::redact_tracker_url_passkey("udp://tracker.opentrackr.org:1337/announce"),
        "udp://tracker.opentrackr.org:1337/announce"
    );
}
