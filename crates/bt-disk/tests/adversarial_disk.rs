//! Adversarial Disk & Path-Confinement Security Suite (`bt-disk`):
//! - Nested multi-hop symlink escapes & dangling symlinks outside `save_path`
//! - Hostile path traversal, embedded NUL, Trojan-Source BiDi overrides, Windows reserved devices
//! - Abrupt child-process `SIGKILL` (`TerminateProcess` on Windows) mid-write crash recovery

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bt_disk::{
    BLOCK_SIZE, BlockRef, BtDiskEngine, DiskConfig, DiskEngine as _, DiskError, FileLayoutEntry,
    PooledBlock, SimStorageBackend, TorrentStorageLayout, VerifyResult,
    path::validate_relative_path,
};
use bt_metainfo::TorrentId;
use bt_sim::{SimDisk, SimDiskConfig, SimRng, VirtualStorage as _};
use sha1::{Digest as _, Sha1};

struct TempDiskDir(PathBuf);

impl TempDiskDir {
    fn new(tag: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("bt_disk_adv_{tag}_{}_{nonce}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDiskDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn prng_block(seed: u64, off: u64) -> Vec<u8> {
    let mut v = vec![0_u8; BLOCK_SIZE];
    SimRng::fill_pattern_at(seed, off, &mut v);
    v
}

fn sha1_of(data: &[u8]) -> [u8; 20] {
    Sha1::digest(data).into()
}

fn make_pooled_slice(bytes: &[u8]) -> Arc<PooledBlock> {
    let mut blk = PooledBlock::new_zeroed();
    if let Some(dst) = blk.as_mut_slice().get_mut(..bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    Arc::new(blk)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_and_dangling_symlink_escapes_blocked_across_sim_and_os() {
    // 1. Deterministic `SimDisk` nested 4-hop symlink + dangling symlink outside save_path.
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0xD15C_AD5E);
    let root = "/downloads/tor1";
    let outside = "/secrets";
    sim_disk.set_mounted(root, true);
    sim_disk.set_mounted(outside, true);
    let sentinel = prng_block(0x5EC2, 0);
    assert!(sim_disk.write_at(outside, "key.bin", 0, &sentinel).is_ok());

    // 4-hop file symlink chain -> outside sentinel & dangling symlink -> non-existent outside path.
    assert!(
        sim_disk
            .create_symlink(root, "hop4.bin", "../../secrets/key.bin")
            .is_ok()
    );
    assert!(
        sim_disk
            .create_symlink(root, "hop3.bin", "hop4.bin")
            .is_ok()
    );
    assert!(
        sim_disk
            .create_symlink(root, "hop2.bin", "hop3.bin")
            .is_ok()
    );
    assert!(
        sim_disk
            .create_symlink(root, "hop1.bin", "hop2.bin")
            .is_ok()
    );
    assert!(
        sim_disk
            .create_symlink(root, "dangling.bin", "../../secrets/future_payload.bin")
            .is_ok()
    );
    assert!(
        sim_disk
            .create_symlink(root, "dir_hop", "../../secrets")
            .is_ok()
    );

    let sim_engine = BtDiskEngine::with_backend(
        DiskConfig::default(),
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::new(bt_sim::SimClock::new()),
    );

    let payload = prng_block(0x1111, 0);
    let h = sha1_of(&payload);
    for (idx, rel) in ["hop1.bin", "dangling.bin", "dir_hop/created_outside.bin"]
        .into_iter()
        .enumerate()
    {
        let tid = TorrentId(u64::try_from(idx).unwrap_or(0).saturating_add(1));
        let layout = TorrentStorageLayout::new_v1(
            tid,
            root,
            u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            vec![FileLayoutEntry {
                rel_path: rel.to_owned(),
                len: u64::try_from(BLOCK_SIZE).unwrap_or(16_384),
                is_pad: false,
                priority: 1,
            }],
            vec![h],
        )
        .unwrap_or_else(|e| panic!("layout failed: {e}"));
        sim_engine
            .register_torrent(layout)
            .unwrap_or_else(|e| panic!("register failed: {e}"));

        let write_res = sim_engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: 0,
                    len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
                },
                make_pooled_slice(&payload),
            )
            .await;
        if write_res.is_ok() {
            let flush_res = sim_engine.flush_piece(tid, 0).await;
            assert!(
                matches!(flush_res, Err(DiskError::PathConfinementViolation(_))),
                "flush into '{rel}' must reject symlink escape, got {flush_res:?}"
            );
        } else {
            assert!(matches!(
                write_res,
                Err(DiskError::PathConfinementViolation(_))
            ));
        }

        let read_res = sim_engine
            .read_block(BlockRef {
                torrent: tid,
                piece: 0,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            })
            .await;
        assert!(
            read_res.is_err(),
            "read through symlink '{rel}' must fail closed"
        );
    }

    // 2. Real OS filesystem nested + dangling symlink escapes (`OsStorageBackend`).
    let tmp = TempDiskDir::new("os_sym");
    let save_dir = tmp.path().join("save");
    let outside_dir = tmp.path().join("outside");
    let _ = std::fs::create_dir_all(&save_dir);
    let _ = std::fs::create_dir_all(&outside_dir);
    let outside_secret = outside_dir.join("secret.bin");
    let _ = std::fs::write(&outside_secret, &sentinel);
    let dangling_target = outside_dir.join("never_existed.bin");

    #[cfg(unix)]
    {
        let hop3 = save_dir.join("os_hop3.bin");
        let hop2 = save_dir.join("os_hop2.bin");
        let hop1 = save_dir.join("os_hop1.bin");
        let dangling = save_dir.join("os_dangling.bin");
        let dir_link = save_dir.join("os_dir_escape");
        assert!(std::os::unix::fs::symlink(&outside_secret, &hop3).is_ok());
        assert!(std::os::unix::fs::symlink(Path::new("os_hop3.bin"), &hop2).is_ok());
        assert!(std::os::unix::fs::symlink(Path::new("os_hop2.bin"), &hop1).is_ok());
        assert!(std::os::unix::fs::symlink(&dangling_target, &dangling).is_ok());
        assert!(std::os::unix::fs::symlink(&outside_dir, &dir_link).is_ok());
    }

    #[cfg(windows)]
    {
        let _ = &outside_secret;
        let _ = &dangling_target;
        // Unprivileged NTFS directory junction works without Developer Mode or elevation.
        let junction_path = save_dir.join("os_dir_escape");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction_path)
            .arg(&outside_dir)
            .output()
            .unwrap_or_else(|e| panic!("mklink /J failed: {e}"));
        assert!(status.status.success(), "mklink /J must succeed");
    }

    let os_engine = BtDiskEngine::new(DiskConfig::default());
    let save_str = save_dir.to_string_lossy().into_owned();

    #[cfg(unix)]
    let os_targets = ["os_hop1.bin", "os_dangling.bin", "os_dir_escape/pwned.bin"];
    #[cfg(windows)]
    let os_targets = ["os_dir_escape/pwned.bin"];

    for (idx, rel) in os_targets.into_iter().enumerate() {
        let tid = TorrentId(u64::try_from(idx).unwrap_or(0).saturating_add(100));
        let layout = TorrentStorageLayout::new_v1(
            tid,
            save_str.clone(),
            u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            vec![FileLayoutEntry {
                rel_path: rel.to_owned(),
                len: u64::try_from(BLOCK_SIZE).unwrap_or(16_384),
                is_pad: false,
                priority: 1,
            }],
            vec![h],
        )
        .unwrap_or_else(|e| panic!("os layout failed: {e}"));
        os_engine
            .register_torrent(layout)
            .unwrap_or_else(|e| panic!("os register failed: {e}"));
        let _ = os_engine
            .write_block(
                BlockRef {
                    torrent: tid,
                    piece: 0,
                    offset: 0,
                    len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
                },
                make_pooled_slice(&payload),
            )
            .await;
        let flush = os_engine.flush_piece(tid, 0).await;
        assert!(
            matches!(flush, Err(DiskError::PathConfinementViolation(_))),
            "OS symlink/reparse '{rel}' must fail with PathConfinementViolation, got {flush:?}"
        );
    }

    assert!(!outside_dir.join("pwned.bin").exists());
    assert!(!outside_dir.join("never_existed.bin").exists());
    assert_eq!(
        std::fs::read(&outside_secret).unwrap_or_default(),
        sentinel,
        "outside sentinel file must remain intact"
    );
}

#[test]
fn hostile_traversal_nul_bidi_and_reserved_device_paths_rejected() {
    let deep_101 = format!("{}leaf.bin", "d/".repeat(101));
    let long_256 = "a".repeat(256);
    let hostile_paths = [
        "",
        ".",
        "..",
        "../escape.bin",
        "sub/../../escape.bin",
        "/abs/root.bin",
        r"\unc\share.bin",
        r"dir\..\escape.bin",
        "C:drive.bin",
        "a:ads_stream",
        "file\0name.bin",
        "dir/\0/file.bin",
        "ctrl\x07bell.bin",
        "del\x7Fchar.bin",
        "trojan\u{202E}gpj.exe",
        "isolate\u{2066}hidden\u{2069}.bin",
        "rtl\u{200F}mark.bin",
        "bom\u{FEFF}prefix.bin",
        "CON",
        "con.txt",
        "PRN",
        "AUX.dat",
        "NUL",
        "COM1.log",
        "LPT9.iso",
        "trailing_dot.",
        "trailing_space ",
        long_256.as_str(),
        deep_101.as_str(),
    ];

    for bad in hostile_paths {
        let res = validate_relative_path(bad);
        assert!(
            matches!(res, Err(DiskError::PathConfinementViolation(_))),
            "hostile path {bad:?} was accepted: {res:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abrupt_child_sigkill_crash_recovery_mid_write_zero_corruption() {
    if let Some(dir_os) = std::env::var_os("BT_DISK_CRASH_CHILD_DIR") {
        let dir = PathBuf::from(dir_os);
        run_crash_child(&dir).await;
        return;
    }

    let tmp = TempDiskDir::new("sigkill");
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
    let mut child = std::process::Command::new(exe)
        .args([
            "--exact",
            "abrupt_child_sigkill_crash_recovery_mid_write_zero_corruption",
            "--nocapture",
        ])
        .env("BT_DISK_CRASH_CHILD_DIR", tmp.path())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn crash child failed: {e}"));

    let stdout = child
        .stdout
        .take()
        .unwrap_or_else(|| panic!("child stdout missing"));
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("READY_FOR_SIGKILL") {
            ready = true;
            break;
        }
        line.clear();
    }
    assert!(ready, "child did not reach READY_FOR_SIGKILL checkpoint");

    // Abrupt OS SIGKILL (TerminateProcess on Windows) while piece 1 is partially written.
    child
        .kill()
        .unwrap_or_else(|e| panic!("kill child failed: {e}"));
    let status = child
        .wait()
        .unwrap_or_else(|e| panic!("wait child failed: {e}"));
    assert!(!status.success());

    // Restart engine from scratch over surviving directory and verify zero corruption!
    let save_dir = tmp.path().to_string_lossy().into_owned();
    let (layout, p0_data, p1_data) = build_two_piece_crash_layout(&save_dir);
    let recovered = BtDiskEngine::new(DiskConfig::default());
    recovered
        .register_torrent(layout)
        .unwrap_or_else(|e| panic!("recovered register failed: {e}"));

    // Piece 0 was cleanly flushed before SIGKILL -> strictly V1Passed(0) with zero corruption!
    assert_eq!(
        recovered
            .verify_piece(TorrentId(707), 0)
            .await
            .unwrap_or_else(|e| panic!("verify piece 0 failed: {e}")),
        VerifyResult::V1Passed(0)
    );
    let read0 = recovered
        .read_block(BlockRef {
            torrent: TorrentId(707),
            piece: 0,
            offset: 0,
            len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
        })
        .await
        .unwrap_or_else(|e| panic!("read piece 0 failed: {e}"));
    assert_eq!(read0.as_slice(), p0_data.get(..BLOCK_SIZE).unwrap_or(&[]));

    // Piece 1 was interrupted mid-write -> must NOT silently pass verification!
    assert_eq!(
        recovered
            .verify_piece(TorrentId(707), 1)
            .await
            .unwrap_or_else(|e| panic!("verify piece 1 failed: {e}")),
        VerifyResult::V1Failed(1)
    );

    // Writing complete piece 1 post-restart cleanly recovers and verifies both pieces.
    for b in 0..2_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let blk = p1_data
            .get(off..off.saturating_add(BLOCK_SIZE))
            .unwrap_or(&[]);
        recovered
            .write_block(
                BlockRef {
                    torrent: TorrentId(707),
                    piece: 1,
                    offset: u32::try_from(off).unwrap_or(0),
                    len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
                },
                make_pooled_slice(blk),
            )
            .await
            .unwrap_or_else(|e| panic!("write p1 failed: {e}"));
    }
    recovered
        .flush_piece(TorrentId(707), 1)
        .await
        .unwrap_or_else(|e| panic!("flush p1 failed: {e}"));
    assert_eq!(
        recovered
            .verify_piece(TorrentId(707), 0)
            .await
            .unwrap_or_else(|e| panic!("verify p0 recheck failed: {e}")),
        VerifyResult::V1Passed(0)
    );
    assert_eq!(
        recovered
            .verify_piece(TorrentId(707), 1)
            .await
            .unwrap_or_else(|e| panic!("verify p1 failed: {e}")),
        VerifyResult::V1Passed(1)
    );
}

fn build_two_piece_crash_layout(save_dir: &str) -> (TorrentStorageLayout, Vec<u8>, Vec<u8>) {
    let piece_len = BLOCK_SIZE.saturating_mul(2);
    let mut p0 = vec![0_u8; piece_len];
    let mut p1 = vec![0_u8; piece_len];
    SimRng::fill_pattern_at(0xC2A5_0001, 0, &mut p0);
    SimRng::fill_pattern_at(0xC2A5_0002, 0, &mut p1);
    let layout = TorrentStorageLayout::new_v1(
        TorrentId(707),
        save_dir.to_owned(),
        u32::try_from(piece_len).unwrap_or(32_768),
        vec![FileLayoutEntry {
            rel_path: "crash_test.bin".to_owned(),
            len: u64::try_from(piece_len.saturating_mul(2)).unwrap_or(0),
            is_pad: false,
            priority: 4,
        }],
        vec![sha1_of(&p0), sha1_of(&p1)],
    )
    .unwrap_or_else(|e| panic!("crash layout failed: {e}"));
    (layout, p0, p1)
}

async fn run_crash_child(save_dir: &Path) {
    let save_str = save_dir.to_string_lossy().into_owned();
    let (layout, p0_data, p1_data) = build_two_piece_crash_layout(&save_str);
    let engine = BtDiskEngine::new(DiskConfig::default());
    engine
        .register_torrent(layout)
        .unwrap_or_else(|e| panic!("child register failed: {e}"));

    // Flush piece 0 cleanly to disk.
    for b in 0..2_usize {
        let off = b.saturating_mul(BLOCK_SIZE);
        let blk = p0_data
            .get(off..off.saturating_add(BLOCK_SIZE))
            .unwrap_or(&[]);
        engine
            .write_block(
                BlockRef {
                    torrent: TorrentId(707),
                    piece: 0,
                    offset: u32::try_from(off).unwrap_or(0),
                    len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
                },
                make_pooled_slice(blk),
            )
            .await
            .unwrap_or_else(|e| panic!("child write p0 failed: {e}"));
    }
    engine
        .flush_piece(TorrentId(707), 0)
        .await
        .unwrap_or_else(|e| panic!("child flush p0 failed: {e}"));

    // Write only half of piece 1 (block 0) and stage flush while block 1 is missing -> killed mid-write!
    let half_p1 = p1_data.get(..BLOCK_SIZE).unwrap_or(&[]);
    engine
        .write_block(
            BlockRef {
                torrent: TorrentId(707),
                piece: 1,
                offset: 0,
                len: u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
            },
            make_pooled_slice(half_p1),
        )
        .await
        .unwrap_or_else(|e| panic!("child write p1 block 0 failed: {e}"));
    let _ = engine.flush_piece(TorrentId(707), 1).await;

    println!("READY_FOR_SIGKILL");
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
}

#[test]
fn confined_symlink_rejects_midpath_dotdot_and_allows_bounded_leading_dotdot() {
    let tmp = TempDiskDir::new("symlink_dotdot");
    let root = tmp.path().join("save");
    let _ = std::fs::create_dir_all(root.join("a/b"));
    let _ = std::fs::write(root.join("target.bin"), b"ok");
    let _ = std::fs::create_dir_all(root.join("sub/p"));

    // Mid-path `..` (`p/../../x`, `a/b/../c`) MUST be rejected BEFORE lexical collapsing.
    for mid_dotdot in ["p/../../x", "sub/../x", "a/b/../c", "p/.."] {
        let res = bt_disk::path::create_confined_symlink(&root, "sub/link_mid", mid_dotdot);
        assert!(
            matches!(res, Err(DiskError::PathConfinementViolation(_))),
            "mid-path '..' target '{mid_dotdot}' must be rejected, got {res:?}"
        );
    }

    // Leading `..` exceeding link_rel parent depth (`sub` has depth 1) MUST be rejected.
    let escape = bt_disk::path::create_confined_symlink(&root, "sub/link_esc", "../../target.bin");
    assert!(
        matches!(escape, Err(DiskError::PathConfinementViolation(_))),
        "unbounded leading '..' must be rejected, got {escape:?}"
    );

    // Strictly bounded leading `..` within `a/b` (depth 2) succeeds (or PermissionDenied if
    // unprivileged Windows lacks symlink privilege, never escaping confinement).
    let bounded = bt_disk::path::create_confined_symlink(&root, "a/b/link_ok", "../../target.bin");
    #[cfg(unix)]
    assert!(
        bounded.is_ok(),
        "bounded leading '..' within root should succeed on Unix: {bounded:?}"
    );
    #[cfg(windows)]
    {
        if let Err(err) = bounded {
            assert!(
                !matches!(err, DiskError::PathConfinementViolation(_)),
                "bounded leading '..' must pass confinement validation on Windows: {err:?}"
            );
        }
    }
}

#[test]
fn handle_pinned_confinement_rejects_reparse_and_escaped_handles() {
    let tmp = TempDiskDir::new("handle_pin");
    let root = tmp.path().join("save");
    let outside = tmp.path().join("outside");
    let _ = std::fs::create_dir_all(&root);
    let _ = std::fs::create_dir_all(&outside);
    let _ = std::fs::write(outside.join("secret.bin"), b"top-secret");

    #[cfg(windows)]
    {
        let junction = root.join("junc");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .unwrap_or_else(|e| panic!("mklink /J failed: {e}"));
        assert!(status.status.success(), "mklink /J must succeed");

        let open_res = bt_disk::path::open_confined_file(&root, "junc/secret.bin", false, false);
        assert!(
            matches!(open_res, Err(DiskError::PathConfinementViolation(_))),
            "Windows handle confinement must reject junction escape, got {open_res:?}"
        );
        let rm_res = bt_disk::path::remove_confined_file(&root, "junc/secret.bin");
        assert!(
            matches!(rm_res, Err(DiskError::PathConfinementViolation(_))),
            "Windows remove_confined_file must reject junction escape, got {rm_res:?}"
        );

        // Also directly verify `bt_sys::fs::verify_opened_handle_confined` on an outside file handle
        // against `canon_root` (checks `GetFinalPathNameByHandleW` boundary directly).
        let outside_file = std::fs::File::open(outside.join("secret.bin"))
            .unwrap_or_else(|e| panic!("open outside failed: {e}"));
        let canon_root = std::fs::canonicalize(&root)
            .unwrap_or_else(|e| panic!("canonicalize root failed: {e}"));
        assert!(
            bt_sys::fs::verify_opened_handle_confined(&outside_file, &canon_root).is_err(),
            "GetFinalPathNameByHandleW check must reject handles outside canon_root"
        );
    }

    #[cfg(unix)]
    {
        assert!(std::os::unix::fs::symlink(&outside, root.join("dir_sym")).is_ok());
        assert!(
            std::os::unix::fs::symlink(outside.join("secret.bin"), root.join("file_sym")).is_ok()
        );

        let dir_res = bt_disk::path::open_confined_file(&root, "dir_sym/secret.bin", false, false);
        assert!(
            matches!(dir_res, Err(DiskError::PathConfinementViolation(_))),
            "openat(O_NOFOLLOW | O_DIRECTORY) must reject dir symlink, got {dir_res:?}"
        );
        let file_res = bt_disk::path::open_confined_file(&root, "file_sym", false, false);
        assert!(
            matches!(file_res, Err(DiskError::PathConfinementViolation(_))),
            "openat(O_NOFOLLOW) must reject file symlink, got {file_res:?}"
        );
        let rm_res = bt_disk::path::remove_confined_file(&root, "file_sym");
        assert!(
            matches!(rm_res, Err(DiskError::PathConfinementViolation(_))),
            "remove_confined_file must reject symlink, got {rm_res:?}"
        );
    }
}
