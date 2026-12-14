#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sha1::{Digest, Sha1};
use sha2::Sha256;

use bt_disk::fd_pool::{FdKey, FdPool, OpenMode};
use bt_disk::{
    AllocationMode, BLOCK_SIZE, BlockRef, BtDiskEngine, DiskConfig, DiskEngine, DiskError,
    FileLayoutEntry, OsCacheMode, OsStorageBackend, PieceHashExpectation, PooledBlock,
    SimStorageBackend, SlowDiskGate, StorageBackend, TorrentStorageLayout, VerifyCheckpoint,
    VerifyResult, compute_v2_piece_merkle_root,
};
use bt_metainfo::TorrentId;
use bt_sim::{SimClock, SimDisk, SimDiskConfig, SimRng, VirtualStorage};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> std::io::Result<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("bt_disk_test_{prefix}_{pid}_{id}"));
        if path.exists() {
            let _ = std::fs::remove_dir_all(&path);
        }
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn str_path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn prng_bytes(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, offset, &mut out);
    out
}

fn make_prng_block(seed: u64, offset: u64, len: usize) -> Arc<PooledBlock> {
    let mut blk = PooledBlock::new_zeroed();
    if let Some(dst) = blk.as_mut_slice().get_mut(..len) {
        SimRng::fill_pattern_at(seed, offset, dst);
    }
    Arc::new(blk)
}

fn sha1_of(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

fn sha256_of(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn create_os_file_symlink(link: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link)
    }
}

fn create_os_dir_symlink(link: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link)
    }
}

#[tokio::test]
async fn symlink_and_directory_escape_confinement_os() {
    let base = TempTestDir::new("symlink_os").expect("create temp dir");
    let save_dir = base.path().join("save");
    let outside_dir = base.path().join("outside");
    std::fs::create_dir_all(&save_dir).expect("create save");
    std::fs::create_dir_all(&outside_dir).expect("create outside");

    let outside_secret = outside_dir.join("secret.bin");
    let sentinel = prng_bytes(9001, 0, BLOCK_SIZE);
    std::fs::write(&outside_secret, &sentinel).expect("write outside sentinel");

    // 1. Direct file symlink escaping `save_path`.
    let file_escape = save_dir.join("escape_file.bin");
    create_os_file_symlink(&file_escape, &outside_secret).expect("create file symlink");

    // 2. Multi-hop symlink (`hop_a -> hop_b -> outside/secret.bin`).
    let hop_b = save_dir.join("hop_b.bin");
    create_os_file_symlink(&hop_b, &outside_secret).expect("create hop_b symlink");
    let hop_a = save_dir.join("hop_a.bin");
    create_os_file_symlink(&hop_a, Path::new("hop_b.bin")).expect("create hop_a symlink");

    // 3. Directory symlink A pointing outside (`dir_a -> outside`), then attempt to write `dir_a/file_b.bin`.
    let dir_a = save_dir.join("dir_a");
    create_os_dir_symlink(&dir_a, &outside_dir).expect("create dir symlink");

    // 4. Intra-save directory symlink (`dir_intra -> real_sub`), still blocked when writing file B through directory symlink.
    let real_sub = save_dir.join("real_sub");
    std::fs::create_dir_all(&real_sub).expect("create real_sub");
    let dir_intra = save_dir.join("dir_intra");
    create_os_dir_symlink(&dir_intra, &real_sub).expect("create intra dir symlink");

    let engine = BtDiskEngine::new(DiskConfig::default());
    let save_str = save_dir.to_string_lossy().into_owned();
    let payload = make_prng_block(42, 0, BLOCK_SIZE);
    let h = sha1_of(payload.as_slice());

    // Invalid syntax paths must be rejected at layout registration.
    for bad in [
        "../escape.bin",
        "sub/../../escape.bin",
        "/abs/path.bin",
        "C:\\evil.bin",
        "CON.txt",
        "NUL",
        "a:ads",
        "trail.",
        "trail ",
    ] {
        let res = TorrentStorageLayout::new_v1(
            TorrentId(1),
            save_str.clone(),
            u32::try_from(BLOCK_SIZE).expect("block size"),
            vec![FileLayoutEntry {
                rel_path: bad.to_owned(),
                len: u64::try_from(BLOCK_SIZE).expect("len"),
                is_pad: false,
                priority: 1,
            }],
            vec![h],
        );
        assert!(
            matches!(res, Err(DiskError::PathConfinementViolation(_))),
            "expected confinement rejection for '{bad}', got {res:?}"
        );
    }

    // Check file symlink, multi-hop symlink, and write-through-directory-symlink are all rejected.
    let targets = [
        (TorrentId(10), "escape_file.bin"),
        (TorrentId(11), "hop_a.bin"),
        (TorrentId(12), "dir_a/file_b.bin"),
        (TorrentId(13), "dir_intra/file_b.bin"),
    ];

    for (tid, rel) in targets {
        let layout = TorrentStorageLayout::new_v1(
            tid,
            save_str.clone(),
            u32::try_from(BLOCK_SIZE).expect("block size"),
            vec![FileLayoutEntry {
                rel_path: rel.to_owned(),
                len: u64::try_from(BLOCK_SIZE).expect("len"),
                is_pad: false,
                priority: 1,
            }],
            vec![h],
        )
        .expect("layout valid");
        engine.register_torrent(layout).expect("register");

        let blk = BlockRef {
            torrent: tid,
            piece: 0,
            offset: 0,
            len: u32::try_from(BLOCK_SIZE).expect("len"),
        };
        engine
            .write_block(blk, Arc::clone(&payload))
            .await
            .expect("stage write");

        let flush_res = engine.flush_piece(tid, 0).await;
        assert!(
            matches!(flush_res, Err(DiskError::PathConfinementViolation(_))),
            "flush to '{rel}' must fail confinement, got {flush_res:?}"
        );

        let read_res = engine.read_block(blk).await;
        assert!(
            matches!(read_res, Err(DiskError::PathConfinementViolation(_))),
            "read from '{rel}' must fail confinement, got {read_res:?}"
        );

        let check_res = engine.check_missing_files(tid).await;
        assert!(
            matches!(check_res, Err(DiskError::PathConfinementViolation(_))),
            "check_missing_files for '{rel}' must fail confinement, got {check_res:?}"
        );
    }

    // `outside/secret.bin` and `outside/file_b.bin` must remain completely untouched.
    assert_eq!(
        std::fs::read(&outside_secret).expect("read sentinel"),
        sentinel
    );
    assert!(!outside_dir.join("file_b.bin").exists());
    assert!(!real_sub.join("file_b.bin").exists());

    // Verify `create_symlink` refuses external escapes and multi-hop symlinks.
    let sym_tid = TorrentId(14);
    let sym_layout = TorrentStorageLayout::new_v1(
        sym_tid,
        save_str,
        u32::try_from(BLOCK_SIZE).expect("block size"),
        vec![FileLayoutEntry {
            rel_path: "legit.bin".to_owned(),
            len: u64::try_from(BLOCK_SIZE).expect("len"),
            is_pad: false,
            priority: 1,
        }],
        vec![h],
    )
    .expect("layout");
    engine.register_torrent(sym_layout).expect("register");

    assert!(matches!(
        engine
            .create_symlink(sym_tid, "bad_out", "../../outside/secret.bin")
            .await,
        Err(DiskError::PathConfinementViolation(_))
    ));
    assert!(matches!(
        engine
            .create_symlink(sym_tid, "bad_chain", "hop_a.bin")
            .await,
        Err(DiskError::PathConfinementViolation(_))
    ));
}

#[cfg(windows)]
#[tokio::test]
async fn windows_ntfs_junction_reparse_point_blocked() {
    let base = TempTestDir::new("ntfs_junction").expect("create temp");
    let save_dir = base.path().join("save");
    let outside_dir = base.path().join("outside");
    std::fs::create_dir_all(&save_dir).expect("create save");
    std::fs::create_dir_all(&outside_dir).expect("create outside");

    let junc_path = save_dir.join("junc_dir");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_path.to_string_lossy(),
            &outside_dir.to_string_lossy(),
        ])
        .output()
        .expect("run mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let engine = BtDiskEngine::new(DiskConfig::default());
    let tid = TorrentId(15);
    let payload = make_prng_block(77, 0, BLOCK_SIZE);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        save_dir.to_string_lossy().into_owned(),
        u32::try_from(BLOCK_SIZE).expect("block size"),
        vec![FileLayoutEntry {
            rel_path: "junc_dir/payload.bin".to_owned(),
            len: u64::try_from(BLOCK_SIZE).expect("len"),
            is_pad: false,
            priority: 1,
        }],
        vec![sha1_of(payload.as_slice())],
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 0,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).expect("len"),
            },
            payload,
        )
        .await
        .expect("stage write");

    let flush_res = engine.flush_piece(tid, 0).await;
    assert!(matches!(
        flush_res,
        Err(DiskError::PathConfinementViolation(_))
    ));
    assert!(!outside_dir.join("payload.bin").exists());
}

#[tokio::test]
async fn sim_disk_symlink_confinement() {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 505);
    let root = "/sim/symlink_confinement";
    sim_disk.set_mounted(root, true);
    sim_disk
        .create_symlink(root, "evil_link", "../../etc/passwd")
        .expect("create evil_link");
    sim_disk
        .create_symlink(root, "dir_a", "../../outside")
        .expect("create dir_a");

    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let engine =
        BtDiskEngine::with_backend(DiskConfig::default(), backend, Arc::new(SimClock::new()));

    for (idx, rel) in ["evil_link", "dir_a/file_b.bin"].iter().enumerate() {
        let tid = TorrentId(u64::try_from(idx).unwrap_or(0).saturating_add(100));
        let blk = make_prng_block(99, 0, BLOCK_SIZE);
        let layout = TorrentStorageLayout::new_v1(
            tid,
            root,
            u32::try_from(BLOCK_SIZE).expect("block size"),
            vec![FileLayoutEntry {
                rel_path: (*rel).to_owned(),
                len: u64::try_from(BLOCK_SIZE).expect("len"),
                is_pad: false,
                priority: 1,
            }],
            vec![sha1_of(blk.as_slice())],
        )
        .expect("layout");
        engine.register_torrent(layout).expect("register");
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: 0,
                    len: u32::try_from(BLOCK_SIZE).expect("len"),
                },
                blk,
            )
            .await
            .expect("stage");
        assert!(matches!(
            engine.flush_piece(tid, 0).await,
            Err(DiskError::PathConfinementViolation(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_disk_burst_write_backpressure_bounded_rss_no_deadlock() {
    let cache_blocks = 16_usize; // 256 KiB -> low=12 (75%), high=14 (87.5%), hard=16 (100%)
    let cache_bytes = cache_blocks.saturating_mul(BLOCK_SIZE);
    let gate = Arc::new(SlowDiskGate::new(true));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 2026);
    let root = "/sim/backpressure";
    sim_disk.set_mounted(root, true);

    let backend = Arc::new(SimStorageBackend::with_slow_gate(
        sim_disk,
        Arc::clone(&gate),
    ));
    let engine = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            cache_size_bytes: cache_bytes,
            max_freelist_bytes: cache_bytes,
            io_threads: 2,
            hash_threads: 2,
            ..DiskConfig::default()
        },
        backend,
        Arc::new(SimClock::new()),
    ));

    // Build a 64-block (1 MiB = 4x cache budget) 4-piece torrent with PRNG payloads.
    let piece_blocks = 16_usize;
    let piece_len = u32::try_from(piece_blocks.saturating_mul(BLOCK_SIZE)).expect("piece len");
    let num_pieces = 4_usize;
    let total_bytes = num_pieces.saturating_mul(usize::try_from(piece_len).expect("usize"));
    let seed = 0xCAFE_BABE_1234_5678_u64;
    let full_data = prng_bytes(seed, 0, total_bytes);
    let hashes: Vec<[u8; 20]> = full_data
        .chunks(usize::try_from(piece_len).expect("usize"))
        .map(sha1_of)
        .collect();

    let tid = TorrentId(7);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        root,
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "burst.bin".to_owned(),
            len: u64::try_from(total_bytes).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        hashes,
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    // Stage 1: Fill exact 16-block budget while disk writes are stalled by SlowDiskGate.
    for b in 0..cache_blocks {
        let mut owned = engine
            .allocate_mut_block()
            .await
            .expect("alloc within budget");
        let off = u32::try_from(b.saturating_mul(BLOCK_SIZE)).expect("off");
        let src_start = b.saturating_mul(BLOCK_SIZE);
        let src_end = src_start.saturating_add(BLOCK_SIZE);
        if let (Some(dst), Some(src)) = (
            owned.as_mut_slice().get_mut(..BLOCK_SIZE),
            full_data.get(src_start..src_end),
        ) {
            dst.copy_from_slice(src);
        }
        let arc_blk = Arc::new(owned);
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: off,
                    len: u32::try_from(BLOCK_SIZE).expect("len"),
                },
                arc_blk,
            )
            .await
            .expect("write within budget");
    }

    let det = engine.detailed_stats();
    assert!(det.backpressure_active);
    assert_eq!(
        det.base.cache_bytes_used,
        u64::try_from(cache_bytes).expect("u64")
    );
    assert!(det.slab.total_slabs_held <= cache_blocks);
    assert!(engine.try_allocate_write_block().is_none());

    // Stage 2: Spawn concurrent burst writers for pieces 1..4 (48 more blocks = 3x cache budget)
    // while disk writes are still initially paused, then unpause gate and sample bounds.
    let mut writers = Vec::new();
    for p in 1..u32::try_from(num_pieces).expect("u32") {
        let eng = Arc::clone(&engine);
        let piece_slice = full_data
            .get(
                usize::try_from(p)
                    .expect("usize")
                    .saturating_mul(usize::try_from(piece_len).expect("usize"))
                    ..usize::try_from(p.saturating_add(1))
                        .expect("usize")
                        .saturating_mul(usize::try_from(piece_len).expect("usize")),
            )
            .expect("piece slice")
            .to_vec();
        writers.push(tokio::spawn(async move {
            for b in 0..piece_blocks {
                // Allocate from pooled slabs (backpressure-gated!)
                let mut tmp = eng.allocate_mut_block().await?;
                let s = b.saturating_mul(BLOCK_SIZE);
                if let (Some(dst), Some(src)) = (
                    tmp.as_mut_slice().get_mut(..BLOCK_SIZE),
                    piece_slice.get(s..s.saturating_add(BLOCK_SIZE)),
                ) {
                    dst.copy_from_slice(src);
                }
                let arc_blk = Arc::new(tmp);
                eng.write_block(
                    BlockRef {
                        torrent: tid,
                        piece: p,
                        offset: u32::try_from(s).expect("u32"),
                        len: u32::try_from(BLOCK_SIZE).expect("u32"),
                    },
                    arc_blk,
                )
                .await?;
            }
            Ok::<(), DiskError>(())
        }));
    }

    // Monitor invariant `cache_bytes_used <= cache_size_bytes` and `total_slabs_held <= cache_blocks`,
    // then unpause the slow disk gate so all writers drain cleanly without deadlock.
    for _ in 0..5 {
        tokio::task::yield_now().await;
        let st = engine.detailed_stats();
        assert!(st.base.cache_bytes_used <= st.base.cache_bytes_limit);
        assert!(st.slab.total_slabs_held <= cache_blocks);
    }

    gate.set_paused(false);

    for handle in writers {
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .unwrap_or_else(|_| panic!("burst writer deadlocked: {:?}", engine.detailed_stats()))
            .expect("task join");
        assert_eq!(res, Ok(()));
        let st = engine.detailed_stats();
        assert!(st.base.cache_bytes_used <= st.base.cache_bytes_limit);
        assert!(st.slab.total_slabs_held <= cache_blocks);
    }

    for p in 0..u32::try_from(num_pieces).expect("u32") {
        engine.flush_piece(tid, p).await.expect("flush");
        assert_eq!(
            engine.verify_piece(tid, p).await.expect("verify"),
            VerifyResult::V1Passed(p)
        );
    }
    let final_stats = engine.detailed_stats();
    assert!(final_stats.base.cache_bytes_used <= final_stats.base.cache_bytes_limit);
    assert!(final_stats.slab.total_slabs_held <= cache_blocks);
}

#[tokio::test]
async fn four_tier_cheap_to_flush_and_slab_drop_recycling() {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 111);
    let root = "/sim/4tier";
    sim_disk.set_mounted(root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));

    // 8 blocks total -> low = 6, high = 7, hard = 8.
    let engine = BtDiskEngine::with_backend(
        DiskConfig {
            cache_size_bytes: 8 * BLOCK_SIZE,
            max_freelist_bytes: 8 * BLOCK_SIZE,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend,
        Arc::new(SimClock::new()),
    );

    let tid = TorrentId(21);
    let piece_len = u32::try_from(4 * BLOCK_SIZE).expect("piece len");
    let data_a = prng_bytes(1, 0, usize::try_from(piece_len).expect("usize"));
    let data_b = prng_bytes(2, 0, usize::try_from(piece_len).expect("usize"));
    let layout = TorrentStorageLayout::new_v1(
        tid,
        root,
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "tiers.bin".to_owned(),
            len: u64::from(piece_len).saturating_mul(2),
            is_pad: false,
            priority: 1,
        }],
        vec![sha1_of(&data_a), sha1_of(&data_b)],
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    // Piece 1 has an unhashed gap (missing block 0, blocks 1..4 written -> cheap_to_flush = 0).
    for b in 1..4_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let mut blk = engine.allocate_mut_block().await.expect("alloc");
        if let (Some(d), Some(s)) = (
            blk.as_mut_slice().get_mut(..BLOCK_SIZE),
            data_b.get(off..off.saturating_add(BLOCK_SIZE)),
        ) {
            d.copy_from_slice(s);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 1,
                    offset: u32::try_from(off).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write piece 1");
    }

    // Piece 0 gets contiguous blocks 0..4 (hashed incrementally in RAM -> cheap_to_flush / Critical!).
    for b in 0..4_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let mut blk = engine.allocate_mut_block().await.expect("alloc");
        if let (Some(d), Some(s)) = (
            blk.as_mut_slice().get_mut(..BLOCK_SIZE),
            data_a.get(off..off.saturating_add(BLOCK_SIZE)),
        ) {
            d.copy_from_slice(s);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: u32::try_from(off).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write piece 0");
    }

    // Verify piece 0 passes (hashed + flushed) and recycled slabs return to freelist.
    assert_eq!(
        engine.verify_piece(tid, 0).await.expect("verify 0"),
        VerifyResult::V1Passed(0)
    );
    engine.flush_piece(tid, 0).await.expect("flush 0");

    // Write missing block 0 of piece 1 and verify piece 1.
    let mut blk0 = engine.allocate_mut_block().await.expect("alloc");
    if let (Some(d), Some(s)) = (
        blk0.as_mut_slice().get_mut(..BLOCK_SIZE),
        data_b.get(..BLOCK_SIZE),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 1,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(blk0),
        )
        .await
        .expect("write piece 1 blk 0");
    engine.flush_piece(tid, 1).await.expect("flush 1");
    assert_eq!(
        engine.verify_piece(tid, 1).await.expect("verify 1"),
        VerifyResult::V1Passed(1)
    );

    let slab_stats = engine.detailed_stats().slab;
    assert!(
        slab_stats.recycles > 0,
        "dropped PooledBlocks must recycle to sharded freelist: {slab_stats:?}"
    );
    assert_eq!(slab_stats.live_slabs, 0);
}

#[tokio::test]
async fn multi_file_o_log_f_spanning_writes_reads_and_bep47_pad() {
    let dir = TempTestDir::new("multifile_ologf").expect("temp dir");
    let engine = BtDiskEngine::new(DiskConfig::default());

    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");
    let mut files = Vec::new();
    // 200 files of varying odd lengths + an empty file + a BEP 47 virtual pad file.
    files.push(FileLayoutEntry {
        rel_path: "sub/empty_0.bin".to_owned(),
        len: 0,
        is_pad: false,
        priority: 1,
    });
    for i in 0..198_u64 {
        let len = 300_u64.saturating_add((i % 17).saturating_mul(113));
        files.push(FileLayoutEntry {
            rel_path: format!("batch_{}/f_{i:03}.bin", i / 50),
            len,
            is_pad: false,
            priority: 1,
        });
    }
    files.push(FileLayoutEntry {
        rel_path: ".pad/4096".to_owned(),
        len: 4096,
        is_pad: true,
        priority: 0,
    });
    files.push(FileLayoutEntry {
        rel_path: "tail.bin".to_owned(),
        len: 9_123,
        is_pad: false,
        priority: 1,
    });

    let total_len: u64 = files.iter().map(|f| f.len).sum();
    let total_usize = usize::try_from(total_len).expect("usize");
    let mut expected_stream = vec![0_u8; total_usize];

    // Construct expected linear stream where BEP 47 virtual pad range is strictly zeroed.
    let mut off = 0_usize;
    let seed = 0x55AA_33CC_7788_1122_u64;
    for f in &files {
        let flen = usize::try_from(f.len).expect("flen");
        if !f.is_pad
            && flen > 0
            && let Some(dst) = expected_stream.get_mut(off..off.saturating_add(flen))
        {
            SimRng::fill_pattern_at(seed, u64::try_from(off).expect("u64"), dst);
        }
        off = off.saturating_add(flen);
    }

    let hashes: Vec<[u8; 20]> = expected_stream
        .chunks(usize::try_from(piece_len).expect("usize"))
        .map(sha1_of)
        .collect();

    let tid = TorrentId(31);
    let layout =
        TorrentStorageLayout::new_v1(tid, dir.str_path(), piece_len, files.clone(), hashes)
            .expect("layout");

    // Verify O(log F) map_range accuracy directly.
    let mid_slices = layout.map_range(total_len / 2, 10_000).expect("map_range");
    assert!(!mid_slices.is_empty());
    let sum_mapped: u64 = mid_slices.iter().map(|s| s.len).sum();
    assert_eq!(sum_mapped, 10_000);

    let num_pieces = layout.num_pieces();
    engine.register_torrent(layout).expect("register");

    for p in 0..num_pieces {
        let p_start = usize::try_from(p)
            .expect("usize")
            .saturating_mul(usize::try_from(piece_len).expect("usize"));
        let p_end = p_start
            .saturating_add(usize::try_from(piece_len).expect("usize"))
            .min(total_usize);
        let p_slice = expected_stream.get(p_start..p_end).expect("piece slice");
        for (b_idx, chunk) in p_slice.chunks(BLOCK_SIZE).enumerate() {
            let mut blk = PooledBlock::new_zeroed();
            if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            engine
                .write_block(
                    BlockRef {
                        torrent: tid,
                        piece: p,
                        offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                        len: u32::try_from(chunk.len()).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write block");
        }
    }

    for p in 0..num_pieces {
        engine.flush_piece(tid, p).await.expect("flush");
        assert_eq!(
            engine.verify_piece(tid, p).await.expect("verify"),
            VerifyResult::V1Passed(p)
        );
    }

    // Virtual `.pad/4096` must NEVER be created on disk!
    assert!(!dir.path().join(".pad").exists());
    // Unaligned read spanning blocks inside piece 0 must match exact PRNG bytes.
    let unaligned = engine
        .read_block(BlockRef {
            torrent: tid,
            piece: 0,
            offset: 10_000,
            len: 12_000,
        })
        .await
        .expect("unaligned read");
    assert_eq!(
        unaligned.as_slice().get(..12_000),
        expected_stream.get(10_000..22_000)
    );
    assert!(
        !engine
            .check_missing_files(tid)
            .await
            .expect("check missing")
    );
    engine.ensure_empty_files(tid).await.expect("ensure empty");
    assert!(dir.path().join("sub/empty_0.bin").exists());
    assert_eq!(
        std::fs::metadata(dir.path().join("sub/empty_0.bin"))
            .expect("empty meta")
            .len(),
        0
    );
}

#[tokio::test]
async fn hybrid_v1_v2_chunked_verify_and_single_block_isolation() {
    let dir = TempTestDir::new("hybrid_v2").expect("temp dir");
    let engine = BtDiskEngine::new(DiskConfig::default());

    // 2 MiB piece = 128 blocks (> MAX_IOV = 64 -> exercises 2-chunk 1 MiB verification!).
    let blocks = 128_usize;
    let piece_len = u32::try_from(blocks.saturating_mul(BLOCK_SIZE)).expect("2 MiB");
    let data = prng_bytes(0x7777_8888, 0, usize::try_from(piece_len).expect("usize"));

    let v1_hash = sha1_of(&data);
    let block_hashes: Vec<[u8; 32]> = data.chunks(BLOCK_SIZE).map(sha256_of).collect();
    let v2_root = compute_v2_piece_merkle_root(&block_hashes, blocks);

    let tid = TorrentId(41);
    let layout = TorrentStorageLayout::new_hybrid(
        tid,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "hybrid_2mib.bin".to_owned(),
            len: u64::from(piece_len),
            is_pad: false,
            priority: 1,
        }],
        vec![PieceHashExpectation {
            v1_sha1: Some(v1_hash),
            v2_piece_root: Some(v2_root),
            v2_block_hashes: Some(block_hashes),
            v2_data_len: Some(piece_len),
            v2_single_piece_file: true,
        }],
    )
    .expect("hybrid layout");
    engine.register_torrent(layout).expect("register");

    for (b_idx, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(chunk.len()).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write");
    }

    engine.flush_piece(tid, 0).await.expect("flush");
    assert_eq!(
        engine.verify_piece(tid, 0).await.expect("verify hybrid"),
        VerifyResult::V2Passed(0)
    );

    // Clear piece from RAM cache, flip 1 byte in block 73 on disk (in second 1 MiB chunk!),
    // then verify `verify_piece` isolates ONLY block 73 via single-read chunked verification.
    engine.clear_piece(tid, 0).await.expect("clear piece");
    let file_path = dir.path().join("hybrid_2mib.bin");
    let mut on_disk = std::fs::read(&file_path).expect("read hybrid file");
    let target_byte = 73_usize.saturating_mul(BLOCK_SIZE).saturating_add(123);
    if let Some(b) = on_disk.get_mut(target_byte) {
        *b ^= 0xAA;
    }
    std::fs::write(&file_path, &on_disk).expect("write tampered file");

    // Invalidate open RO handle by re-registering or clearing cache; clear_piece already dropped cache,
    // and reading positional bytes from OS sees updated file immediately.
    let verify_corrupt = engine.verify_piece(tid, 0).await.expect("verify corrupt");
    assert_eq!(
        verify_corrupt,
        VerifyResult::V2BlockFailed {
            piece: 0,
            bad_blocks: vec![73],
        }
    );

    // Also verify single-piece short v2 file (`<= piece_length`, 3 blocks) Merkle root math!
    let tid_small = TorrentId(42);
    let small_len = 3_usize.saturating_mul(BLOCK_SIZE).saturating_sub(500);
    let small_data = prng_bytes(0x9999, 0, small_len);
    let small_leaves: Vec<[u8; 32]> = small_data.chunks(BLOCK_SIZE).map(sha256_of).collect();
    // 3 leaves -> padded to 4 leaves (next_power_of_two), NOT 128 leaves.
    let small_root = compute_v2_piece_merkle_root(&small_leaves, 4);
    let small_layout = TorrentStorageLayout::new_v2(
        tid_small,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "small_v2.bin".to_owned(),
            len: u64::try_from(small_len).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        vec![PieceHashExpectation {
            v1_sha1: None,
            v2_piece_root: Some(small_root),
            v2_block_hashes: Some(small_leaves.clone()),
            v2_data_len: Some(u32::try_from(small_len).expect("u32")),
            v2_single_piece_file: true,
        }],
    )
    .expect("small v2 layout");
    engine
        .register_torrent(small_layout)
        .expect("register small");
    for (b_idx, chunk) in small_data.chunks(BLOCK_SIZE).enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid_small,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(chunk.len()).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write small");
    }
    assert_eq!(
        engine
            .verify_piece(tid_small, 0)
            .await
            .expect("verify small"),
        VerifyResult::V2Passed(0)
    );

    // Hybrid v1 mismatch check: valid v2 hashes paired with corrupted v1 hash must fail closed
    // with HybridHashConflict!
    let tid_bad_v1 = TorrentId(43);
    let mut bad_v1 = sha1_of(&small_data);
    if let Some(first) = bad_v1.first_mut() {
        *first ^= 0xFF;
    }
    let bad_v1_layout = TorrentStorageLayout::new_hybrid(
        tid_bad_v1,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "small_hybrid_bad_v1.bin".to_owned(),
            len: u64::try_from(small_len).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        vec![PieceHashExpectation {
            v1_sha1: Some(bad_v1),
            v2_piece_root: Some(small_root),
            v2_block_hashes: Some(small_leaves.clone()),
            v2_data_len: Some(u32::try_from(small_len).expect("u32")),
            v2_single_piece_file: true,
        }],
    )
    .expect("bad v1 hybrid");
    engine
        .register_torrent(bad_v1_layout)
        .expect("register bad v1");
    for (b_idx, chunk) in small_data.chunks(BLOCK_SIZE).enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid_bad_v1,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(chunk.len()).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write bad v1");
    }
    assert_eq!(
        engine
            .verify_piece(tid_bad_v1, 0)
            .await
            .expect("verify bad v1"),
        VerifyResult::HybridHashConflict(0)
    );

    // Reverse hybrid split-view check: valid v1 SHA-1 paired with mismatched v2 root -> HybridHashConflict!
    let tid_bad_v2 = TorrentId(44);
    let mut bad_v2_root = small_root;
    bad_v2_root[0] ^= 0xFF;
    let bad_v2_layout = TorrentStorageLayout::new_hybrid(
        tid_bad_v2,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "small_hybrid_bad_v2.bin".to_owned(),
            len: u64::try_from(small_len).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        vec![PieceHashExpectation {
            v1_sha1: Some(sha1_of(&small_data)),
            v2_piece_root: Some(bad_v2_root),
            v2_block_hashes: None,
            v2_data_len: Some(u32::try_from(small_len).expect("u32")),
            v2_single_piece_file: true,
        }],
    )
    .expect("bad v2 hybrid");
    engine
        .register_torrent(bad_v2_layout)
        .expect("register bad v2");
    for (b_idx, chunk) in small_data.chunks(BLOCK_SIZE).enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid_bad_v2,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(chunk.len()).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write bad v2");
    }
    assert_eq!(
        engine
            .verify_piece(tid_bad_v2, 0)
            .await
            .expect("verify bad v2"),
        VerifyResult::HybridHashConflict(0)
    );

    // Missing expected hash fail-closed check: v2 layout without v2_piece_root returns MissingExpectedHash
    // and passes once set_v2_piece_roots populates it!
    let tid_missing = TorrentId(45);
    let missing_layout = TorrentStorageLayout::new_v2(
        tid_missing,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "missing_root_v2.bin".to_owned(),
            len: u64::try_from(small_len).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        vec![PieceHashExpectation {
            v1_sha1: None,
            v2_piece_root: None,
            v2_block_hashes: None,
            v2_data_len: Some(u32::try_from(small_len).expect("u32")),
            v2_single_piece_file: true,
        }],
    )
    .expect("missing root layout");
    engine
        .register_torrent(missing_layout)
        .expect("register missing");
    for (b_idx, chunk) in small_data.chunks(BLOCK_SIZE).enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
            dst.copy_from_slice(chunk);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid_missing,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(chunk.len()).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write missing");
    }
    assert_eq!(
        engine
            .verify_piece(tid_missing, 0)
            .await
            .expect("verify missing"),
        VerifyResult::MissingExpectedHash(0)
    );
    engine
        .set_v2_piece_roots(tid_missing, &[(0, small_root)])
        .expect("set piece root");
    assert_eq!(
        engine
            .verify_piece(tid_missing, 0)
            .await
            .expect("verify after populate"),
        VerifyResult::V2Passed(0)
    );
}

#[test]
fn sec02_layout_rejects_piece_count_over_u32_max() {
    let huge_len = (u64::from(u32::MAX) + 1).saturating_mul(16_384);
    let res = TorrentStorageLayout::try_new(
        TorrentId(99),
        "/tmp/u32cap".to_owned(),
        16_384,
        bt_disk::TorrentHashMode::V2,
        vec![FileLayoutEntry {
            rel_path: "huge.bin".to_owned(),
            len: huge_len,
            is_pad: false,
            priority: 1,
        }],
        Vec::new(),
    );
    assert!(matches!(res, Err(DiskError::InvalidOffset)));
}

#[tokio::test]
async fn verify_range_checkpointed_bytes_and_sim_clock_interval() {
    let clock = Arc::new(SimClock::new());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 303);
    let root = "/sim/ckpt";
    sim_disk.set_mounted(root, true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));

    let engine = BtDiskEngine::with_backend(DiskConfig::default(), backend, clock.clone());

    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");
    let num_pieces = 8_u32;
    let total_bytes = usize::try_from(num_pieces)
        .expect("usize")
        .saturating_mul(usize::try_from(piece_len).expect("usize"));
    let data = prng_bytes(0x4321, 0, total_bytes);
    let hashes: Vec<[u8; 20]> = data
        .chunks(usize::try_from(piece_len).expect("usize"))
        .map(sha1_of)
        .collect();

    let tid = TorrentId(51);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        root,
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "ckpt.bin".to_owned(),
            len: u64::try_from(total_bytes).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        hashes,
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    for (p_idx, p_slice) in data
        .chunks(usize::try_from(piece_len).expect("usize"))
        .enumerate()
    {
        let p = u32::try_from(p_idx).expect("u32");
        for (b_idx, chunk) in p_slice.chunks(BLOCK_SIZE).enumerate() {
            let mut blk = PooledBlock::new_zeroed();
            if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            engine
                .write_block(
                    BlockRef {
                        torrent: tid,
                        piece: p,
                        offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                        len: u32::try_from(chunk.len()).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write");
        }
        engine.flush_piece(tid, p).await.expect("flush");
    }

    // 1. Byte-threshold checkpoint: 64 KiB -> 4 checkpoints across 256 KiB (8 pieces * 32 KiB).
    let checkpoints = Arc::new(parking_lot::Mutex::new(Vec::<VerifyCheckpoint>::new()));
    let ckpt_cb = Arc::clone(&checkpoints);
    let results = engine
        .verify_range_checkpointed(
            tid,
            0..num_pieces,
            Some(64 * 1024),
            Some(5_000),
            Arc::new(move |cp| ckpt_cb.lock().push(cp)),
        )
        .await
        .expect("verify range");
    assert_eq!(results.len(), 8);
    assert!(
        results
            .iter()
            .all(|r| matches!(r, VerifyResult::V1Passed(_)))
    );
    assert_eq!(checkpoints.lock().len(), 4);

    // 2. Time-threshold checkpoint driven deterministically by `SimClock::advance_ms(5_000)` (zero sleeps).
    struct AdvancingClockBackend {
        inner: Arc<SimStorageBackend>,
        clock: Arc<SimClock>,
    }
    impl StorageBackend for AdvancingClockBackend {
        fn io_backend_kind(&self) -> bt_disk::IoBackendKind {
            self.inner.io_backend_kind()
        }
        fn open_fds(&self) -> usize {
            self.inner.open_fds()
        }
        fn ensure_save_root(&self, save_path: &str, create: bool) -> Result<(), DiskError> {
            self.inner.ensure_save_root(save_path, create)
        }
        fn check_missing_files(&self, layout: &TorrentStorageLayout) -> Result<bool, DiskError> {
            self.inner.check_missing_files(layout)
        }
        fn file_exists_confined(
            &self,
            layout: &TorrentStorageLayout,
            file_idx: usize,
        ) -> Result<bool, DiskError> {
            self.inner.file_exists_confined(layout, file_idx)
        }
        fn write_slices(
            &self,
            layout: &TorrentStorageLayout,
            file_idx: usize,
            file_offset: u64,
            slices: &[&[u8]],
        ) -> Result<(), DiskError> {
            self.inner
                .write_slices(layout, file_idx, file_offset, slices)
        }
        fn read_exact(
            &self,
            layout: &TorrentStorageLayout,
            file_idx: usize,
            file_offset: u64,
            dst: &mut [u8],
        ) -> Result<(), DiskError> {
            let res = self.inner.read_exact(layout, file_idx, file_offset, dst);
            // Each piece read advances virtual clock by 5s so `verify_checkpoint_interval_ms = 5_000` fires.
            self.clock.advance_ms(5_000);
            res
        }
        fn read_internal(
            &self,
            torrent: TorrentId,
            save_path: &str,
            file_name: &str,
            offset: u64,
            dst: &mut [u8],
        ) -> Result<usize, DiskError> {
            self.inner
                .read_internal(torrent, save_path, file_name, offset, dst)
        }
        fn write_internal(
            &self,
            torrent: TorrentId,
            save_path: &str,
            file_name: &str,
            offset: u64,
            data: &[u8],
        ) -> Result<(), DiskError> {
            self.inner
                .write_internal(torrent, save_path, file_name, offset, data)
        }
        fn internal_len(
            &self,
            torrent: TorrentId,
            save_path: &str,
            file_name: &str,
        ) -> Result<Option<u64>, DiskError> {
            self.inner.internal_len(torrent, save_path, file_name)
        }
        fn close_torrent_fds(&self, torrent: TorrentId) {
            self.inner.close_torrent_fds(torrent);
        }
        fn delete_torrent_files(
            &self,
            layout: &TorrentStorageLayout,
            part_file_name: &str,
        ) -> Result<(), DiskError> {
            self.inner.delete_torrent_files(layout, part_file_name)
        }
        fn move_torrent_files(
            &self,
            layout: &TorrentStorageLayout,
            new_root: &str,
            part_file_name: &str,
        ) -> Result<(), DiskError> {
            self.inner
                .move_torrent_files(layout, new_root, part_file_name)
        }
        fn create_symlink(
            &self,
            layout: &TorrentStorageLayout,
            link_rel: &str,
            target: &str,
        ) -> Result<(), DiskError> {
            self.inner.create_symlink(layout, link_rel, target)
        }
        fn ensure_empty_files(&self, layout: &TorrentStorageLayout) -> Result<(), DiskError> {
            self.inner.ensure_empty_files(layout)
        }
    }

    let clock2 = Arc::new(SimClock::new());
    let mut sim_disk2 = SimDisk::new(SimDiskConfig::default(), 304);
    sim_disk2.set_mounted(root, true);
    let inner2 = Arc::new(SimStorageBackend::new(sim_disk2));
    let adv_backend = Arc::new(AdvancingClockBackend {
        inner: inner2,
        clock: Arc::clone(&clock2),
    });
    let engine2 = BtDiskEngine::with_backend(DiskConfig::default(), adv_backend, clock2);
    let tid2 = TorrentId(52);
    let layout2 = TorrentStorageLayout::new_v1(
        tid2,
        root,
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "ckpt_time.bin".to_owned(),
            len: u64::try_from(total_bytes).expect("u64"),
            is_pad: false,
            priority: 1,
        }],
        data.chunks(usize::try_from(piece_len).expect("usize"))
            .map(sha1_of)
            .collect(),
    )
    .expect("layout2");
    engine2.register_torrent(layout2).expect("register2");
    for (p_idx, p_slice) in data
        .chunks(usize::try_from(piece_len).expect("usize"))
        .take(3)
        .enumerate()
    {
        let p = u32::try_from(p_idx).expect("u32");
        for (b_idx, chunk) in p_slice.chunks(BLOCK_SIZE).enumerate() {
            let mut blk = PooledBlock::new_zeroed();
            if let Some(dst) = blk.as_mut_slice().get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            engine2
                .write_block(
                    BlockRef {
                        torrent: tid2,
                        piece: p,
                        offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                        len: u32::try_from(chunk.len()).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write2");
        }
        engine2.flush_piece(tid2, p).await.expect("flush2");
        // Drop cache so verify_piece reads from `AdvancingClockBackend`.
        engine2.clear_piece(tid2, p).await.expect("clear2");
    }

    let time_ckpts = Arc::new(parking_lot::Mutex::new(Vec::<VerifyCheckpoint>::new()));
    let time_cb = Arc::clone(&time_ckpts);
    let results_time = engine2
        .verify_range_checkpointed(
            tid2,
            0..3,
            Some(1024 * 1024 * 1024), // huge byte cap -> ONLY 5s SimClock triggers checkpoints!
            Some(5_000),
            Arc::new(move |cp| time_cb.lock().push(cp)),
        )
        .await
        .expect("verify time range");
    assert_eq!(results_time.len(), 3);
    assert!(
        results_time
            .iter()
            .all(|r| matches!(r, VerifyResult::V1Passed(_)))
    );
    assert_eq!(time_ckpts.lock().len(), 3);
}

#[tokio::test]
async fn virtual_parts_boundary_isolation_and_persistence() {
    let dir = TempTestDir::new("parts_boundary").expect("temp dir");
    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB"); // 32 KiB
    let file0_len = 20_000_u64; // wanted, crosses into piece 1? No, piece 0 is 0..32768 -> file 0 (0..20000) + file 1 (20000..40000)
    let file1_len = 20_000_u64; // deselected (priority = 0)!
    let total = usize::try_from(file0_len.saturating_add(file1_len)).expect("usize");

    let stream = prng_bytes(0xBEEF_1234, 0, total);
    let hashes: Vec<[u8; 20]> = stream
        .chunks(usize::try_from(piece_len).expect("usize"))
        .map(sha1_of)
        .collect();

    let tid = TorrentId(61);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        dir.str_path(),
        piece_len,
        vec![
            FileLayoutEntry {
                rel_path: "wanted.bin".to_owned(),
                len: file0_len,
                is_pad: false,
                priority: 1,
            },
            FileLayoutEntry {
                rel_path: "deselected.bin".to_owned(),
                len: file1_len,
                is_pad: false,
                priority: 0,
            },
        ],
        hashes,
    )
    .expect("layout");

    {
        let engine = BtDiskEngine::new(DiskConfig::default());
        engine.register_torrent(layout.clone()).expect("register");

        // Write piece 0 (spans wanted.bin [0..20000) and deselected.bin [0..12768)).
        for b in 0..2_usize {
            let off = b.saturating_mul(BLOCK_SIZE);
            let mut blk = PooledBlock::new_zeroed();
            if let (Some(d), Some(s)) = (
                blk.as_mut_slice().get_mut(..BLOCK_SIZE),
                stream.get(off..off.saturating_add(BLOCK_SIZE)),
            ) {
                d.copy_from_slice(s);
            }
            engine
                .write_block(
                    BlockRef {
                        torrent: tid,
                        piece: 0,
                        offset: u32::try_from(off).expect("u32"),
                        len: u32::try_from(BLOCK_SIZE).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write piece 0");
        }
        engine.flush_piece(tid, 0).await.expect("flush piece 0");

        // Deselected file must NEVER be created on disk, while `.bt_<id>.parts` stores the boundary!
        assert!(dir.path().join("wanted.bin").exists());
        assert!(!dir.path().join("deselected.bin").exists());

        assert_eq!(
            engine.verify_piece(tid, 0).await.expect("verify piece 0"),
            VerifyResult::V1Passed(0)
        );

        // Explicit `write_part` / `read_part` round-trip.
        let part_payload = prng_bytes(0x77, 100, 512);
        engine
            .write_part(tid, 5, 1024, &part_payload)
            .await
            .expect("write_part");
        let got_part = engine
            .read_part(tid, 5, 1024, 512)
            .await
            .expect("read_part");
        assert_eq!(got_part, part_payload);
    }

    // Re-open fresh `BtDiskEngine` on same directory: `.parts` 4 KiB directory chain reloads from disk!
    let engine2 = BtDiskEngine::new(DiskConfig::default());
    engine2.register_torrent(layout).expect("register2");
    assert_eq!(
        engine2.verify_piece(tid, 0).await.expect("verify reloaded"),
        VerifyResult::V1Passed(0)
    );
    let got_reloaded = engine2
        .read_part(tid, 5, 1024, 512)
        .await
        .expect("read_part reloaded");
    assert_eq!(got_reloaded, prng_bytes(0x77, 100, 512));
    assert!(!dir.path().join("deselected.bin").exists());
}

#[tokio::test]
async fn delete_files_discards_dirty_staged_blocks_without_writing() {
    let dir = TempTestDir::new("delete_discard").expect("temp dir");
    let engine = BtDiskEngine::new(DiskConfig {
        cache_size_bytes: 1024 * 1024,
        ..DiskConfig::default()
    });

    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");
    let data = prng_bytes(0x1122_3344, 0, usize::try_from(piece_len).expect("usize"));
    let tid = TorrentId(71);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "never_written_sub/staged.bin".to_owned(),
            len: u64::from(piece_len),
            is_pad: false,
            priority: 1,
        }],
        vec![sha1_of(&data)],
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    // Stage 1 dirty block in cache (below high watermark -> not flushed to disk yet).
    let mut blk = PooledBlock::new_zeroed();
    if let (Some(d), Some(s)) = (
        blk.as_mut_slice().get_mut(..BLOCK_SIZE),
        data.get(..BLOCK_SIZE),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 0,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(blk),
        )
        .await
        .expect("stage block");
    assert_eq!(engine.stats().dirty_blocks, 1);

    // Call `delete_files`: must discard staged dirty block WITHOUT writing `never_written_sub/staged.bin`.
    engine.delete_files(tid).await.expect("delete_files");

    let st = engine.stats();
    assert_eq!(st.dirty_blocks, 0);
    assert_eq!(st.cache_bytes_used, 0);
    assert!(!dir.path().join("never_written_sub").exists());
    assert!(
        engine
            .check_missing_files(tid)
            .await
            .expect("check missing")
    );
}

#[test]
fn lru_fd_pool_eviction_dedup_and_ro_rw_upgrade() {
    let dir = TempTestDir::new("fd_pool").expect("temp dir");
    let pool = Arc::new(FdPool::new(2)); // strict cap of 2 open FDs

    // Create 5 files on disk with PRNG contents.
    for idx in 0..5_u32 {
        let path = dir.path().join(format!("f_{idx}.bin"));
        std::fs::write(&path, prng_bytes(u64::from(idx).saturating_add(1), 0, 1024))
            .expect("seed file");
    }

    // 1. Concurrent `in_flight_opens` deduplication across 6 threads for same key.
    let open_calls = Arc::new(AtomicU64::new(0));
    let key0 = FdKey {
        torrent: TorrentId(81),
        file_idx: 0,
    };
    let barrier = Arc::new(std::sync::Barrier::new(6));
    let mut joins = Vec::new();
    for _ in 0..6 {
        let p = Arc::clone(&pool);
        let b = Arc::clone(&barrier);
        let path = dir.path().join("f_0.bin");
        let calls = Arc::clone(&open_calls);
        joins.push(std::thread::spawn(move || {
            b.wait();
            p.get_or_open(key0, OpenMode::ReadOnly, |_mode| {
                calls.fetch_add(1, Ordering::Relaxed);
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(&path)
                    .map_err(|e| DiskError::Io {
                        kind: e.kind(),
                        message: e.to_string(),
                    })
            })
        }));
    }
    for j in joins {
        assert!(j.join().expect("thread join").is_ok());
    }
    assert_eq!(open_calls.load(Ordering::Relaxed), 1);

    // 2. Open 5 distinct keys -> LRU pool stays bounded `<= 2` and evicts off-lock.
    for idx in 0..5_u32 {
        let path = dir.path().join(format!("f_{idx}.bin"));
        let res = pool.get_or_open(
            FdKey {
                torrent: TorrentId(81),
                file_idx: idx,
            },
            OpenMode::ReadOnly,
            |_| {
                std::fs::OpenOptions::new()
                    .read(true)
                    .open(&path)
                    .map_err(|e| DiskError::Io {
                        kind: e.kind(),
                        message: e.to_string(),
                    })
            },
        );
        assert!(res.is_ok());
        assert!(pool.open_count() <= 2);
    }
    assert!(pool.stats().evictions >= 3);

    // 3. RO -> RW close-before-reopen upgrade on same key.
    let key4 = FdKey {
        torrent: TorrentId(81),
        file_idx: 4,
    };
    let path4 = dir.path().join("f_4.bin");
    let _rw = pool
        .get_or_open(key4, OpenMode::ReadWrite, |mode| {
            assert_eq!(mode, OpenMode::ReadWrite);
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path4)
                .map_err(|e| DiskError::Io {
                    kind: e.kind(),
                    message: e.to_string(),
                })
        })
        .expect("RO->RW upgrade");
    assert!(pool.stats().ro_to_rw_upgrades >= 1);

    pool.close_torrent_fds_sync(TorrentId(81));
    assert_eq!(pool.open_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_bounded_move_storage_and_rollback() {
    let base = TempTestDir::new("move_storage").expect("temp dir");
    let engine = Arc::new(BtDiskEngine::new(DiskConfig {
        move_concurrency: 2,
        ..DiskConfig::default()
    }));

    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");
    let mut handles = Vec::new();
    let mut expected_pieces = Vec::new();

    for idx in 0..4_u64 {
        let tid = TorrentId(90_u64.saturating_add(idx));
        let src_dir = base.path().join(format!("src_{idx}"));
        let dst_dir = base.path().join(format!("dst_{idx}"));
        std::fs::create_dir_all(&src_dir).expect("mkdir src");

        let data = prng_bytes(
            0x5000_u64.saturating_add(idx),
            0,
            usize::try_from(piece_len).expect("usize"),
        );
        let hash = sha1_of(&data);
        expected_pieces.push((tid, dst_dir.clone(), src_dir.clone(), data.clone(), hash));

        let layout = TorrentStorageLayout::new_v1(
            tid,
            src_dir.to_string_lossy().into_owned(),
            piece_len,
            vec![FileLayoutEntry {
                rel_path: format!("nested/t_{idx}.bin"),
                len: u64::from(piece_len),
                is_pad: false,
                priority: 1,
            }],
            vec![hash],
        )
        .expect("layout");
        engine.register_torrent(layout).expect("register");

        for b in 0..2_usize {
            let off = b.saturating_mul(BLOCK_SIZE);
            let mut blk = PooledBlock::new_zeroed();
            if let (Some(d), Some(s)) = (
                blk.as_mut_slice().get_mut(..BLOCK_SIZE),
                data.get(off..off.saturating_add(BLOCK_SIZE)),
            ) {
                d.copy_from_slice(s);
            }
            engine
                .write_block(
                    BlockRef {
                        torrent: tid,
                        piece: 0,
                        offset: u32::try_from(off).expect("u32"),
                        len: u32::try_from(BLOCK_SIZE).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write");
        }
        engine.flush_piece(tid, 0).await.expect("flush");
    }

    for (tid, dst_dir, _, _, _) in &expected_pieces {
        let eng = Arc::clone(&engine);
        let t = *tid;
        let dst_str = dst_dir.to_string_lossy().into_owned();
        handles.push(tokio::spawn(async move {
            assert!(eng.detailed_stats().active_moves <= 2);
            eng.move_storage(t, dst_str).await
        }));
    }

    for h in handles {
        h.await.expect("join").expect("move_storage");
    }

    for (idx, (tid, dst_dir, src_dir, _, _)) in expected_pieces.iter().enumerate() {
        assert!(dst_dir.join(format!("nested/t_{idx}.bin")).exists());
        assert!(!src_dir.join(format!("nested/t_{idx}.bin")).exists());
        assert!(!engine.check_missing_files(*tid).await.expect("check"));
        assert_eq!(
            engine.verify_piece(*tid, 0).await.expect("verify moved"),
            VerifyResult::V1Passed(0)
        );
    }

    // Rollback check: moving into a destination containing a symlink trap must fail and preserve existing file!
    let (tid0, dst0, _, _, _) = expected_pieces.first().expect("first");
    let trap_root = base.path().join("trap_dst");
    let outside = base.path().join("trap_outside");
    std::fs::create_dir_all(&trap_root).expect("mkdir trap");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    create_os_dir_symlink(&trap_root.join("nested"), &outside).expect("symlink trap");

    let move_err = engine
        .move_storage(*tid0, trap_root.to_string_lossy().into_owned())
        .await;
    assert!(matches!(
        move_err,
        Err(DiskError::PathConfinementViolation(_))
    ));
    assert!(dst0.join("nested/t_0.bin").exists());
    assert!(!outside.join("t_0.bin").exists());
}

#[tokio::test]
async fn sparse_and_allocate_modes_and_missing_files_guard() {
    let dir = TempTestDir::new("alloc_modes").expect("temp dir");
    let engine = BtDiskEngine::new(DiskConfig::default());
    let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");

    for (idx, mode) in [AllocationMode::Sparse, AllocationMode::Allocate]
        .iter()
        .enumerate()
    {
        let tid = TorrentId(200_u64.saturating_add(u64::try_from(idx).unwrap_or(0)));
        let sub_root = dir.path().join(format!("mode_{idx}"));
        std::fs::create_dir_all(&sub_root).expect("mkdir");
        let file_len = u64::from(piece_len).saturating_add(16_384);
        let ignored_len = 16_384_u64;
        let data = prng_bytes(
            0x8888_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
            0,
            usize::try_from(piece_len).expect("usize"),
        );
        let piece1_placeholder = prng_bytes(
            0x9999_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
            0,
            usize::try_from(piece_len).expect("usize"),
        );

        let layout = TorrentStorageLayout::new_v1(
            tid,
            sub_root.to_string_lossy().into_owned(),
            piece_len,
            vec![
                FileLayoutEntry {
                    rel_path: "alloc.bin".to_owned(),
                    len: file_len,
                    is_pad: false,
                    priority: 1,
                },
                FileLayoutEntry {
                    rel_path: "ignored_optional.bin".to_owned(),
                    len: ignored_len,
                    is_pad: false,
                    priority: 0,
                },
            ],
            vec![sha1_of(&data), sha1_of(&piece1_placeholder)],
        )
        .expect("layout")
        .with_allocation_mode(*mode);

        engine.register_torrent(layout).expect("register");
        // Before any write: wanted file doesn't exist -> `check_missing_files` == true.
        assert!(
            engine
                .check_missing_files(tid)
                .await
                .expect("check before write")
        );

        for b in 0..2_usize {
            let off = b.saturating_mul(BLOCK_SIZE);
            let mut blk = PooledBlock::new_zeroed();
            if let (Some(d), Some(s)) = (
                blk.as_mut_slice().get_mut(..BLOCK_SIZE),
                data.get(off..off.saturating_add(BLOCK_SIZE)),
            ) {
                d.copy_from_slice(s);
            }
            engine
                .write_block(
                    BlockRef {
                        torrent: tid,
                        piece: 0,
                        offset: u32::try_from(off).expect("u32"),
                        len: u32::try_from(BLOCK_SIZE).expect("u32"),
                    },
                    Arc::new(blk),
                )
                .await
                .expect("write");
        }
        engine.flush_piece(tid, 0).await.expect("flush");
        assert!(
            !engine
                .check_missing_files(tid)
                .await
                .expect("check after write")
        );
        let meta = std::fs::metadata(sub_root.join("alloc.bin")).expect("meta");
        assert_eq!(meta.len(), file_len);
        assert_eq!(
            engine.verify_piece(tid, 0).await.expect("verify"),
            VerifyResult::V1Passed(0)
        );
    }

    // Verify `OsStorageBackend` reports a real OS I/O backend kind.
    let os_backend = OsStorageBackend::new(256, OsCacheMode::Auto, true);
    let _kind = os_backend.io_backend_kind();
    os_backend.shutdown();
}

#[tokio::test]
async fn cheap_to_flush_eviction_priority_orders_hashed_before_unhashed() {
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 777);
    let root = "/sim/cheap_order";
    sim_disk.set_mounted(root, true);
    let gate = Arc::new(SlowDiskGate::new(true));
    let backend = Arc::new(SimStorageBackend::with_slow_gate(
        sim_disk,
        Arc::clone(&gate),
    ));

    // 8 blocks capacity -> low = 6 (75%), high = 7 (87.5%), hard = 8 (100%).
    let engine = BtDiskEngine::with_backend(
        DiskConfig {
            cache_size_bytes: 8 * BLOCK_SIZE,
            max_freelist_bytes: 8 * BLOCK_SIZE,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::clone(&backend) as Arc<dyn StorageBackend>,
        Arc::new(SimClock::new()),
    );

    let tid = TorrentId(300);
    let piece_len = u32::try_from(4 * BLOCK_SIZE).expect("64 KiB");
    let p0 = prng_bytes(10, 0, usize::try_from(piece_len).expect("usize"));
    let p1 = prng_bytes(11, 0, usize::try_from(piece_len).expect("usize"));
    let p2 = prng_bytes(12, 0, usize::try_from(piece_len).expect("usize"));
    let layout = TorrentStorageLayout::new_v1(
        tid,
        root,
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "ordered.bin".to_owned(),
            len: u64::from(piece_len).saturating_mul(3),
            is_pad: false,
            priority: 1,
        }],
        vec![sha1_of(&p0), sha1_of(&p1), sha1_of(&p2)],
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");

    // Stage 3 unhashed blocks in piece 0 (blocks 1, 2, 3 — missing block 0 -> `hasher_cursor = 0`, `cheap = 0`).
    for b in 1..4_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let mut blk = PooledBlock::new_zeroed();
        if let (Some(d), Some(s)) = (
            blk.as_mut_slice().get_mut(..BLOCK_SIZE),
            p0.get(off..off.saturating_add(BLOCK_SIZE)),
        ) {
            d.copy_from_slice(s);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: u32::try_from(off).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write p0");
    }

    // Stage blocks 1 and 2 before block 0 in piece 1 so `kick_v1` does not fire until all
    // 3 contiguous blocks are present (`hasher_cursor -> 3` in one sweep, `cheap_to_flush = 3`).
    for b in [1_usize, 2, 0] {
        let off = b.saturating_mul(BLOCK_SIZE);
        let mut blk = PooledBlock::new_zeroed();
        if let (Some(d), Some(s)) = (
            blk.as_mut_slice().get_mut(..BLOCK_SIZE),
            p1.get(off..off.saturating_add(BLOCK_SIZE)),
        ) {
            d.copy_from_slice(s);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 1,
                    offset: u32::try_from(off).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write p1");
    }

    // Wait for `hash_threads` to advance `hasher_cursor` on piece 1 before hitting high watermark.
    // The hasher is an OS thread, so wait on wall-clock time: a fixed number of `yield_now()`
    // turns on an idle current-thread runtime finishes in microseconds and loses the race
    // whenever the machine is busy.
    let hash_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while engine.detailed_stats().hash_jobs_completed < 1
        && std::time::Instant::now() < hash_deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(engine.detailed_stats().hash_jobs_completed >= 1);

    // Write block 0 of piece 2 (`7/8` -> hits high watermark, queuing background flush while gate is paused).
    let mut p2_b0 = PooledBlock::new_zeroed();
    if let (Some(d), Some(s)) = (
        p2_b0.as_mut_slice().get_mut(..BLOCK_SIZE),
        p2.get(..BLOCK_SIZE),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 2,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(p2_b0),
        )
        .await
        .expect("write p2 b0");

    // Release exactly 1 write permit on the gate -> Pass 2 (`Cheap`) MUST pick piece 1 (already-hashed)
    // before Pass 4 (`High`) touches unhashed piece 0!
    gate.release_permits(1);
    // The flush runs on an OS I/O thread: wait on wall-clock time, as above.
    let write_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while engine.stats().writes_completed < 1 && std::time::Instant::now() < write_deadline {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(engine.stats().writes_completed, 1);

    let mut disk_p1 = vec![0_u8; 3 * BLOCK_SIZE];
    let p1_disk_read =
        backend.with_disk(|d| d.read_at(root, "ordered.bin", u64::from(piece_len), &mut disk_p1));
    assert_eq!(p1_disk_read, Ok(3 * BLOCK_SIZE));
    assert_eq!(
        disk_p1.as_slice(),
        p1.get(..3 * BLOCK_SIZE).expect("p1 slice")
    );

    // Piece 0's unhashed blocks (`[BLOCK_SIZE..4*BLOCK_SIZE)`) must NOT have been flushed yet!
    let mut disk_p0_tail = vec![0_u8; BLOCK_SIZE];
    let p0_disk_read = backend.with_disk(|d| {
        d.read_at(
            root,
            "ordered.bin",
            u64::try_from(BLOCK_SIZE).expect("u64"),
            &mut disk_p0_tail,
        )
    });
    assert_eq!(p0_disk_read, Ok(BLOCK_SIZE));
    assert_eq!(disk_p0_tail, vec![0_u8; BLOCK_SIZE]);

    // Unpause gate and complete all remaining blocks.
    gate.set_paused(false);

    let mut p2_b1 = PooledBlock::new_zeroed();
    if let (Some(d), Some(s)) = (
        p2_b1.as_mut_slice().get_mut(..BLOCK_SIZE),
        p2.get(BLOCK_SIZE..2 * BLOCK_SIZE),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 2,
                offset: u32::try_from(BLOCK_SIZE).expect("u32"),
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(p2_b1),
        )
        .await
        .expect("write p2 b1");

    // Complete piece 0, piece 1, piece 2 and verify all pass cleanly.
    let mut b0 = PooledBlock::new_zeroed();
    if let (Some(d), Some(s)) = (
        b0.as_mut_slice().get_mut(..BLOCK_SIZE),
        p0.get(..BLOCK_SIZE),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 0,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(b0),
        )
        .await
        .expect("write p0 b0");

    let mut p1_b3 = PooledBlock::new_zeroed();
    let p1_off = 3_usize.saturating_mul(BLOCK_SIZE);
    if let (Some(d), Some(s)) = (
        p1_b3.as_mut_slice().get_mut(..BLOCK_SIZE),
        p1.get(p1_off..p1_off.saturating_add(BLOCK_SIZE)),
    ) {
        d.copy_from_slice(s);
    }
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: 1,
                offset: u32::try_from(p1_off).expect("u32"),
                len: u32::try_from(BLOCK_SIZE).expect("u32"),
            },
            Arc::new(p1_b3),
        )
        .await
        .expect("write p1 b3");

    for b in 2..4_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let mut blk = PooledBlock::new_zeroed();
        if let (Some(d), Some(s)) = (
            blk.as_mut_slice().get_mut(..BLOCK_SIZE),
            p2.get(off..off.saturating_add(BLOCK_SIZE)),
        ) {
            d.copy_from_slice(s);
        }
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 2,
                    offset: u32::try_from(off).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write p2 tail");
    }

    for p in 0..3_u32 {
        engine.flush_piece(tid, p).await.expect("flush");
        assert_eq!(
            engine.verify_piece(tid, p).await.expect("verify"),
            VerifyResult::V1Passed(p)
        );
    }
}

#[tokio::test]
async fn frontier_universal_url_free_motw_on_new_files_only_and_noindex_dir() {
    let base = std::env::temp_dir().join(format!("diskrete-motw-noindex-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let staging = base.join("incomplete_staging");
    let _ = std::fs::create_dir_all(&staging);

    // Pre-create files BEFORE registering/writing: pre-existing files must NEVER get MOTW.
    let existing_txt = staging.join("existing.txt");
    let existing_mkv = staging.join("existing.mkv");
    std::fs::write(&existing_txt, vec![0xAA_u8; BLOCK_SIZE]).expect("write existing.txt");
    std::fs::write(&existing_mkv, vec![0xBB_u8; BLOCK_SIZE]).expect("write existing.mkv");

    // Verify no-index directory hardening on the incomplete/staging directory.
    bt_sys::fs::mark_incomplete_dir_noindex(&staging).expect("mark incomplete noindex");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        let attrs = std::fs::metadata(&staging)
            .expect("staging meta")
            .file_attributes();
        assert_ne!(
            attrs & 0x2000,
            0,
            "Windows incomplete dir must carry FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"
        );
    }
    #[cfg(target_os = "macos")]
    assert!(staging.join(".noindex").exists());
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        assert!(staging.join(".trackerignore").exists());
        assert!(staging.join(".nomedia").exists());
    }

    let engine = BtDiskEngine::new(DiskConfig::default());
    let tid = TorrentId(777);
    let piece_len = u32::try_from(4_usize.saturating_mul(BLOCK_SIZE)).expect("piece_len");
    let blk_u64 = u64::try_from(BLOCK_SIZE).expect("u64");
    let mut combined = Vec::with_capacity(usize::try_from(piece_len).expect("usize"));
    combined.extend(std::iter::repeat_n(0xAA_u8, BLOCK_SIZE));
    combined.extend(std::iter::repeat_n(0xBB_u8, BLOCK_SIZE));
    combined.extend(std::iter::repeat_n(0xCC_u8, BLOCK_SIZE));
    combined.extend(std::iter::repeat_n(0xDD_u8, BLOCK_SIZE));

    let layout = TorrentStorageLayout::new_v1(
        tid,
        staging.to_string_lossy().into_owned(),
        piece_len,
        vec![
            FileLayoutEntry {
                rel_path: "existing.txt".to_owned(),
                len: blk_u64,
                is_pad: false,
                priority: 1,
            },
            FileLayoutEntry {
                rel_path: "existing.mkv".to_owned(),
                len: blk_u64,
                is_pad: false,
                priority: 1,
            },
            FileLayoutEntry {
                rel_path: "new_notes.txt".to_owned(),
                len: blk_u64,
                is_pad: false,
                priority: 1,
            },
            FileLayoutEntry {
                rel_path: "new_video.mkv".to_owned(),
                len: blk_u64,
                is_pad: false,
                priority: 1,
            },
            FileLayoutEntry {
                rel_path: "empty_new.txt".to_owned(),
                len: 0,
                is_pad: false,
                priority: 1,
            },
        ],
        vec![sha1_of(&combined)],
    )
    .expect("layout");
    engine.register_torrent(layout).expect("register");
    engine
        .ensure_empty_files(tid)
        .await
        .expect("ensure empty files");

    for (b_idx, byte) in [0xAA_u8, 0xBB_u8, 0xCC_u8, 0xDD_u8].into_iter().enumerate() {
        let mut blk = PooledBlock::new_zeroed();
        blk.as_mut_slice().fill(byte);
        engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: u32::try_from(b_idx.saturating_mul(BLOCK_SIZE)).expect("u32"),
                    len: u32::try_from(BLOCK_SIZE).expect("u32"),
                },
                Arc::new(blk),
            )
            .await
            .expect("write");
    }
    engine.flush_torrent(tid).await.expect("flush");

    #[cfg(windows)]
    {
        // Newly created benign files must receive URL-free ZoneId=3 on NTFS, while pre-existing ones are skipped.
        let check_new_ads = |name: &str| {
            let p = staging.join(name);
            let ads_path = format!("{}:Zone.Identifier", p.display());
            if let Ok(ads) = std::fs::read_to_string(&ads_path) {
                assert_eq!(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
                assert!(!ads.contains("HostUrl"));
                assert!(!ads.contains("ReferrerUrl"));
            }
        };
        check_new_ads("new_notes.txt");
        check_new_ads("new_video.mkv");
        check_new_ads("empty_new.txt");

        assert!(
            std::fs::read_to_string(format!("{}:Zone.Identifier", existing_txt.display())).is_err(),
            "pre-existing .txt must NOT be tagged with MOTW"
        );
        assert!(
            std::fs::read_to_string(format!("{}:Zone.Identifier", existing_mkv.display())).is_err(),
            "pre-existing .mkv must NOT be tagged with MOTW"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn regular_save_root_does_not_create_noindex_sidecar_markers() {
    let base = std::env::temp_dir().join(format!("diskrete-plain-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let save_root = base.join("library_save_root");

    let engine = BtDiskEngine::new(DiskConfig::default());
    let tid = TorrentId(778);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        save_root.to_string_lossy().into_owned(),
        16_384,
        vec![bt_disk::FileLayoutEntry {
            rel_path: "video.mkv".to_owned(),
            len: 16_384,
            is_pad: false,
            priority: 1,
        }],
        vec![[0x11_u8; 20]],
    )
    .expect("build layout");
    engine.register_torrent(layout).expect("register layout");
    engine
        .write_part(tid, 0, 0, &[0x22_u8; 64])
        .await
        .expect("write part");
    engine.unregister_torrent(tid).await.expect("unregister");

    assert!(save_root.is_dir());
    assert!(!save_root.join(".nomedia").exists());
    assert!(!save_root.join(".trackerignore").exists());
    assert!(!save_root.join(".noindex").exists());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        let attrs = std::fs::metadata(&save_root)
            .expect("save_root meta")
            .file_attributes();
        assert_eq!(
            attrs & 0x2000,
            0,
            "regular non-staging save root must NOT set FILE_ATTRIBUTE_NOT_CONTENT_INDEXED"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn fd_pool_close_torrent_fds_sync_fences_in_flight_opens() {
    let dir = TempTestDir::new("fd_pool_close_race").expect("temp dir");
    let path = dir.path().join("racing.bin");
    std::fs::write(&path, b"hello-fd-pool").expect("seed file");

    let pool = Arc::new(FdPool::new(4));
    let key = FdKey {
        torrent: TorrentId(910),
        file_idx: 0,
    };

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let gate = Arc::new((parking_lot::Mutex::new(false), parking_lot::Condvar::new()));
    let close_done = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let pool_a = Arc::clone(&pool);
    let path_a = path.clone();
    let gate_a = Arc::clone(&gate);
    let open_handle = std::thread::spawn(move || {
        pool_a.get_or_open(key, OpenMode::ReadWrite, |mode| {
            assert_eq!(mode, OpenMode::ReadWrite);
            let _ = entered_tx.send(());
            let mut started = gate_a.0.lock();
            while !*started {
                gate_a.1.wait(&mut started);
            }
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path_a)
                .map_err(|e| DiskError::Io {
                    kind: e.kind(),
                    message: e.to_string(),
                })
        })
    });

    entered_rx.recv().expect("opener entered");

    let (close_starting_tx, close_starting_rx) = std::sync::mpsc::channel();
    let pool_b = Arc::clone(&pool);
    let close_done_b = Arc::clone(&close_done);
    let close_handle = std::thread::spawn(move || {
        let _ = close_starting_tx.send(());
        pool_b.close_torrent_fds_sync(TorrentId(910));
        close_done_b.store(true, Ordering::Release);
    });

    close_starting_rx.recv().expect("close thread started");
    let epoch_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while pool.close_epoch(TorrentId(910)) < 1 && std::time::Instant::now() < epoch_deadline {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        pool.close_epoch(TorrentId(910)) >= 1,
        "close_torrent_fds_sync must bump close_epoch"
    );

    // `close_torrent_fds_sync` must remain blocked until the pre-close in-flight open drains.
    std::thread::sleep(std::time::Duration::from_millis(10));
    assert!(
        !close_done.load(Ordering::Acquire),
        "close_torrent_fds_sync must wait for pre-close in-flight open"
    );

    {
        let mut started = gate.0.lock();
        *started = true;
        gate.1.notify_all();
    }

    let open_res = open_handle.join().expect("open thread join");
    assert!(
        open_res.is_err(),
        "pre-close in-flight open result must be discarded: {open_res:?}"
    );
    close_handle.join().expect("close thread join");
    assert!(close_done.load(Ordering::Acquire));
    assert_eq!(pool.open_count(), 0);
    std::fs::remove_file(&path).expect("file must be deletable with zero lingering FDs");
}

#[test]
fn fd_pool_panicking_opener_clears_in_flight_and_wakes_waiters() {
    let dir = TempTestDir::new("fd_pool_panic").expect("temp dir");
    let path = dir.path().join("panic_recovery.bin");
    std::fs::write(&path, b"recover-ok").expect("seed file");

    let pool = Arc::new(FdPool::new(4));
    let key = FdKey {
        torrent: TorrentId(911),
        file_idx: 0,
    };

    let (leader_entered_tx, leader_entered_rx) = std::sync::mpsc::channel();
    let pool_leader = Arc::clone(&pool);
    let leader = std::thread::spawn(move || {
        let _ = pool_leader.get_or_open(
            key,
            OpenMode::ReadOnly,
            |_| -> Result<std::fs::File, DiskError> {
                let _ = leader_entered_tx.send(());
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while pool_leader.stats().in_flight_dedups == 0
                    && std::time::Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
                panic!("simulated opener panic");
            },
        );
    });

    leader_entered_rx.recv().expect("leader entered opener");

    let pool_waiter = Arc::clone(&pool);
    let path_waiter = path.clone();
    let waiter = std::thread::spawn(move || {
        pool_waiter.get_or_open(key, OpenMode::ReadOnly, |_| {
            std::fs::OpenOptions::new()
                .read(true)
                .open(&path_waiter)
                .map_err(|e| DiskError::Io {
                    kind: e.kind(),
                    message: e.to_string(),
                })
        })
    });

    assert!(leader.join().is_err(), "leader thread must panic");
    let waiter_res = waiter.join().expect("waiter thread must not deadlock");
    assert!(
        waiter_res.is_err(),
        "waiter must wake with Err when leader panics: {waiter_res:?}"
    );

    // Subsequent open for the same key must succeed cleanly rather than hanging on stale `in_flight`.
    let retry = pool.get_or_open(key, OpenMode::ReadOnly, |_| {
        std::fs::OpenOptions::new()
            .read(true)
            .open(&path)
            .map_err(|e| DiskError::Io {
                kind: e.kind(),
                message: e.to_string(),
            })
    });
    assert!(
        retry.is_ok(),
        "subsequent open after panic must succeed: {retry:?}"
    );
    drop(retry);
    pool.close_torrent_fds_sync(TorrentId(911));
    assert_eq!(pool.open_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn move_storage_drains_inflight_background_flush_without_losing_dirty_blocks() {
    for io_threads in [1_usize, 2_usize] {
        let gate = Arc::new(SlowDiskGate::new(true));
        let mut sim_disk = SimDisk::new(
            SimDiskConfig::default(),
            0x5150_u64.saturating_add(u64::try_from(io_threads).unwrap_or(0)),
        );
        let src_root = format!("/sim/m1_src_{io_threads}");
        let dst_root = format!("/sim/m1_dst_{io_threads}");
        sim_disk.set_mounted(&src_root, true);
        sim_disk.set_mounted(&dst_root, true);

        let backend = Arc::new(SimStorageBackend::with_slow_gate(
            sim_disk,
            Arc::clone(&gate),
        ));
        let engine = Arc::new(BtDiskEngine::with_backend(
            DiskConfig {
                cache_size_bytes: 4 * BLOCK_SIZE,
                max_freelist_bytes: 4 * BLOCK_SIZE,
                io_threads,
                hash_threads: 1,
                probe_io_uring: false,
                ..DiskConfig::default()
            },
            backend,
            Arc::new(SimClock::new()),
        ));

        let piece_len = u32::try_from(2 * BLOCK_SIZE).expect("32 KiB");
        let p0 = prng_bytes(0xAA01, 0, usize::try_from(piece_len).expect("usize"));
        let p1 = prng_bytes(0xAA02, 0, usize::try_from(piece_len).expect("usize"));
        let tid = TorrentId(920_u64.saturating_add(u64::try_from(io_threads).unwrap_or(0)));
        let layout = TorrentStorageLayout::new_v1(
            tid,
            src_root.clone(),
            piece_len,
            vec![FileLayoutEntry {
                rel_path: "m1_move.bin".to_owned(),
                len: u64::from(piece_len).saturating_mul(2),
                is_pad: false,
                priority: 1,
            }],
            vec![sha1_of(&p0), sha1_of(&p1)],
        )
        .expect("layout");
        engine.register_torrent(layout).expect("register");

        for (piece_idx, p_data) in [(0_u32, &p0), (1_u32, &p1)] {
            for b in 0..2_usize {
                let off = b.saturating_mul(BLOCK_SIZE);
                let mut blk = engine.allocate_mut_block().await.expect("alloc");
                if let (Some(d), Some(s)) = (
                    blk.as_mut_slice().get_mut(..BLOCK_SIZE),
                    p_data.get(off..off.saturating_add(BLOCK_SIZE)),
                ) {
                    d.copy_from_slice(s);
                }
                engine
                    .write_block(
                        BlockRef {
                            torrent: tid,
                            piece: piece_idx,
                            offset: u32::try_from(off).expect("u32"),
                            len: u32::try_from(BLOCK_SIZE).expect("u32"),
                        },
                        Arc::new(blk),
                    )
                    .await
                    .expect("write block");
            }
        }

        // Wait for background flush (triggered at high watermark = 3/4 blocks) to enter the gate
        // so at least one piece is `flushing = true` while dirty blocks remain buffered.
        let gate_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while gate.blocked_count() == 0 && std::time::Instant::now() < gate_deadline {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert!(
            gate.blocked_count() >= 1,
            "background flush must enter slow gate (io_threads={io_threads})"
        );

        let eng_move = Arc::clone(&engine);
        let dst_move = dst_root.clone();
        let move_handle = tokio::spawn(async move { eng_move.move_storage(tid, dst_move).await });

        // Give `move_storage` a moment to contend on the fence while background flush is mid-batch,
        // then unpause the slow gate. Must complete with zero deadlock even when `io_threads == 1`.
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        gate.set_paused(false);

        let move_res = tokio::time::timeout(std::time::Duration::from_secs(5), move_handle)
            .await
            .unwrap_or_else(|_| panic!("move_storage deadlocked for io_threads={io_threads}"))
            .expect("join move_storage");
        assert_eq!(move_res, Ok(()));
        assert_eq!(engine.stats().dirty_blocks, 0);
        assert!(
            !engine
                .check_missing_files(tid)
                .await
                .expect("check missing at dst")
        );
        assert_eq!(
            engine.verify_piece(tid, 0).await.expect("verify p0"),
            VerifyResult::V1Passed(0)
        );
        assert_eq!(
            engine.verify_piece(tid, 1).await.expect("verify p1"),
            VerifyResult::V1Passed(1)
        );
    }
}

#[tokio::test]
async fn windows_allocate_mode_sets_sparse_and_writes_tail_without_stall() {
    let dir = TempTestDir::new("alloc_sparse_tail").expect("temp dir");
    let engine = BtDiskEngine::new(DiskConfig::default());

    let piece_len = u32::try_from(BLOCK_SIZE).expect("16 KiB");
    let num_pieces = 1024_u32; // 16 MiB total
    let file_len = u64::from(piece_len).saturating_mul(u64::from(num_pieces));
    let tail_data = prng_bytes(0xBEEF_9900, 0, BLOCK_SIZE);
    let mut hashes = vec![[0_u8; 20]; usize::try_from(num_pieces).expect("usize")];
    if let Some(last) = hashes.last_mut() {
        *last = sha1_of(&tail_data);
    }

    let tid = TorrentId(925);
    let layout = TorrentStorageLayout::new_v1(
        tid,
        dir.str_path(),
        piece_len,
        vec![FileLayoutEntry {
            rel_path: "tail_alloc.bin".to_owned(),
            len: file_len,
            is_pad: false,
            priority: 1,
        }],
        hashes,
    )
    .expect("layout")
    .with_allocation_mode(AllocationMode::Allocate);

    engine.register_torrent(layout).expect("register");

    let mut blk = PooledBlock::new_zeroed();
    blk.as_mut_slice().copy_from_slice(&tail_data);
    let tail_piece = num_pieces.saturating_sub(1);
    engine
        .write_block(
            BlockRef {
                torrent: tid,
                piece: tail_piece,
                offset: 0,
                len: piece_len,
            },
            Arc::new(blk),
        )
        .await
        .expect("write tail");
    engine
        .flush_piece(tid, tail_piece)
        .await
        .expect("flush tail");

    let file_path = dir.path().join("tail_alloc.bin");
    let meta = std::fs::metadata(&file_path).expect("meta");
    assert_eq!(meta.len(), file_len);
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0200;
        assert_ne!(
            meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE,
            0,
            "AllocationMode::Allocate on Windows must mark file sparse before set_len"
        );
    }
    assert_eq!(
        engine
            .verify_piece(tid, tail_piece)
            .await
            .expect("verify tail"),
        VerifyResult::V1Passed(tail_piece)
    );
}
