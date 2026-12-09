#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bt_disk::path::remove_confined_file;
use bt_disk::{
    BLOCK_SIZE, ClusterRelocateEntry, ClusterRelocateOptions, DiskError, FileLayoutEntry,
    OsCacheMode, OsStorageBackend, StorageBackend as _, TorrentStorageLayout,
    hardlink_confined_file, query_file_identity, query_file_identity_confined_roots,
    relocate_cluster_files, same_file_identity,
};
use bt_metainfo::TorrentId;
use bt_sim::SimRng;

struct TempClusterDir {
    path: PathBuf,
    junctions: Vec<PathBuf>,
}

impl TempClusterDir {
    fn new(tag: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "bt_disk_cluster_{tag}_{}_{id}_{nonce}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        if let Err(err) = std::fs::create_dir_all(&path) {
            panic!("failed to create temp cluster dir: {err}");
        }
        Self {
            path,
            junctions: Vec::new(),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(windows)]
    fn track_junction(&mut self, junc: PathBuf) {
        self.junctions.push(junc);
    }
}

impl Drop for TempClusterDir {
    fn drop(&mut self) {
        for junc in self.junctions.drain(..) {
            let _ = std::fs::remove_dir(&junc);
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    SimRng::fill_pattern_at(seed, 0, &mut out);
    out
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        panic!("create parent dir {} failed: {err}", parent.display());
    }
    if let Err(err) = std::fs::write(path, data) {
        panic!("write file {} failed: {err}", path.display());
    }
}

#[test]
fn file_identity_matches_hardlinked_siblings_and_distinguishes_copies() {
    let base = TempClusterDir::new("id-match");
    let root_a = base.path().join("torrent_a");
    let root_b = base.path().join("torrent_b");
    let payload = prng_bytes(0xC001, 4096);

    write_file(&root_a.join("Season1").join("ep01.mkv"), &payload);
    if let Err(err) = std::fs::create_dir_all(&root_b) {
        panic!("mkdir root_b failed: {err}");
    }
    if let Err(err) =
        hardlink_confined_file(&root_a, "Season1/ep01.mkv", &root_b, "Season1/ep01.mkv")
    {
        panic!("hardlink sibling failed: {err}");
    }
    write_file(&root_b.join("Season1").join("ep01_copy.mkv"), &payload);

    let id_a = query_file_identity(&root_a, "Season1/ep01.mkv")
        .unwrap_or_else(|e| panic!("query id_a failed: {e}"));
    let id_b = query_file_identity(&root_b, "Season1/ep01.mkv")
        .unwrap_or_else(|e| panic!("query id_b failed: {e}"));
    let id_copy = query_file_identity(&root_b, "Season1/ep01_copy.mkv")
        .unwrap_or_else(|e| panic!("query id_copy failed: {e}"));

    assert!(id_a.same_identity(&id_b));
    assert!(id_a.same_device(&id_b));
    assert_eq!(id_a.key(), id_b.key());
    assert_eq!(id_a.link_count, 2);
    assert_eq!(id_b.link_count, 2);
    assert!(id_a.is_hardlinked());
    assert!(
        same_file_identity(&root_a, "Season1/ep01.mkv", &root_b, "Season1/ep01.mkv")
            .unwrap_or(false)
    );

    assert!(!id_a.same_identity(&id_copy));
    assert_ne!(id_a.key(), id_copy.key());
    assert_eq!(id_copy.link_count, 1);
    assert!(!id_copy.is_hardlinked());
    assert!(
        !same_file_identity(
            &root_a,
            "Season1/ep01.mkv",
            &root_b,
            "Season1/ep01_copy.mkv"
        )
        .unwrap_or(true)
    );
}

#[test]
fn unlinking_one_sibling_decrements_link_count_without_destroying_sibling_data() {
    let base = TempClusterDir::new("unlink-dec");
    let root_a = base.path().join("tor_a");
    let root_b = base.path().join("tor_b");
    let payload = prng_bytes(0xD002, 8192);

    write_file(&root_a.join("pack").join("data.bin"), &payload);
    if let Err(err) = hardlink_confined_file(&root_a, "pack/data.bin", &root_b, "pack/data.bin") {
        panic!("hardlink failed: {err}");
    }

    let before_b = query_file_identity(&root_b, "pack/data.bin")
        .unwrap_or_else(|e| panic!("query before_b failed: {e}"));
    assert_eq!(before_b.link_count, 2);

    let removed = remove_confined_file(&root_a, "pack/data.bin")
        .unwrap_or_else(|e| panic!("remove_confined_file failed: {e}"));
    assert!(removed);
    assert!(!root_a.join("pack").join("data.bin").exists());

    let after_b = query_file_identity(&root_b, "pack/data.bin")
        .unwrap_or_else(|e| panic!("query after_b failed: {e}"));
    assert_eq!(after_b.key(), before_b.key());
    assert_eq!(after_b.link_count, 1);
    assert!(!after_b.is_hardlinked());
    assert_eq!(
        std::fs::read(root_b.join("pack").join("data.bin")).ok(),
        Some(payload)
    );
}

#[test]
fn same_volume_cluster_relocate_preserves_identity_link_count_and_external_links() {
    let base = TempClusterDir::new("same-vol");
    let approved = base.path().join("approved");
    let external = base.path().join("media_lib");
    let src_a = approved.join("src_a");
    let src_b = approved.join("src_b");
    let dst_a = approved.join("dst_a");
    let dst_b = approved.join("dst_b");

    let video_bytes = prng_bytes(0x1234_5678, 32 * 1024);
    let a_nfo = b"release-a-nfo".to_vec();
    let b_nfo = b"release-b-nfo".to_vec();

    write_file(&src_a.join("Movie").join("video.bin"), &video_bytes);
    write_file(&src_a.join("Movie").join("empty.txt"), &[]);
    write_file(&src_a.join("a.nfo"), &a_nfo);
    write_file(&src_b.join("b.nfo"), &b_nfo);

    if let Err(err) = hardlink_confined_file(&src_a, "Movie/video.bin", &src_b, "Movie/video.bin") {
        panic!("hardlink src_b video failed: {err}");
    }
    if let Err(err) = hardlink_confined_file(&src_a, "Movie/empty.txt", &src_b, "Movie/empty.txt") {
        panic!("hardlink src_b empty failed: {err}");
    }
    if let Err(err) = hardlink_confined_file(&src_a, "Movie/video.bin", &external, "video.bin") {
        panic!("hardlink external video failed: {err}");
    }

    let orig_video_id = query_file_identity(&src_a, "Movie/video.bin")
        .unwrap_or_else(|e| panic!("orig video id: {e}"));
    let orig_empty_id = query_file_identity(&src_a, "Movie/empty.txt")
        .unwrap_or_else(|e| panic!("orig empty id: {e}"));
    assert_eq!(orig_video_id.link_count, 3);
    assert_eq!(orig_empty_id.link_count, 2);

    let entries = vec![
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "Movie/video.bin".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "Movie/video.bin".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "Movie/video.bin".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "Movie/video.bin".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "Movie/empty.txt".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "Movie/empty.txt".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "Movie/empty.txt".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "Movie/empty.txt".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "a.nfo".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "a.nfo".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "b.nfo".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "b.nfo".to_owned(),
        },
    ];

    let report = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &entries,
        ClusterRelocateOptions::default(),
    )
    .unwrap_or_else(|e| panic!("same-volume relocate failed: {e}"));

    assert_eq!(report.unique_identities, 4);
    assert_eq!(report.same_volume_linked, 6);
    assert_eq!(report.cross_volume_copied, 0);
    assert_eq!(report.bytes_copied, 0);

    let dst_a_video = query_file_identity_confined_roots(
        std::slice::from_ref(&approved),
        &dst_a,
        "Movie/video.bin",
    )
    .unwrap_or_else(|e| panic!("dst_a video id: {e}"));
    let dst_b_video = query_file_identity_confined_roots(
        std::slice::from_ref(&approved),
        &dst_b,
        "Movie/video.bin",
    )
    .unwrap_or_else(|e| panic!("dst_b video id: {e}"));
    let ext_video = query_file_identity(&external, "video.bin")
        .unwrap_or_else(|e| panic!("external video id: {e}"));

    assert_eq!(dst_a_video.key(), orig_video_id.key());
    assert_eq!(dst_b_video.key(), orig_video_id.key());
    assert_eq!(ext_video.key(), orig_video_id.key());
    assert_eq!(dst_a_video.link_count, 3);
    assert_eq!(dst_b_video.link_count, 3);
    assert_eq!(ext_video.link_count, 3);

    let dst_a_empty = query_file_identity(&dst_a, "Movie/empty.txt")
        .unwrap_or_else(|e| panic!("dst_a empty id: {e}"));
    let dst_b_empty = query_file_identity(&dst_b, "Movie/empty.txt")
        .unwrap_or_else(|e| panic!("dst_b empty id: {e}"));
    assert_eq!(dst_a_empty.key(), orig_empty_id.key());
    assert_eq!(dst_b_empty.key(), orig_empty_id.key());
    assert_eq!(dst_a_empty.link_count, 2);

    assert_eq!(std::fs::read(dst_a.join("a.nfo")).ok(), Some(a_nfo));
    assert_eq!(std::fs::read(dst_b.join("b.nfo")).ok(), Some(b_nfo));
    assert!(!src_a.join("Movie").join("video.bin").exists());
    assert!(!src_b.join("Movie").join("video.bin").exists());
    assert!(!src_a.join("Movie").exists());
    assert!(!src_b.join("Movie").exists());
}

#[test]
fn cross_volume_copy_fallback_verifies_bytes_and_preserves_sibling_hardlinks_at_destination() {
    let base = TempClusterDir::new("cross-vol");
    let approved = base.path().join("approved");
    let external = base.path().join("media_lib");
    let src_a = approved.join("src_a");
    let src_b = approved.join("src_b");
    let dst_a = approved.join("dst_a");
    let dst_b = approved.join("dst_b");

    // Mix non-zero and zero blocks to exercise sparse copy + SHA-256 verification.
    let mut video_bytes = prng_bytes(0x55AA_9911, BLOCK_SIZE);
    video_bytes.extend(std::iter::repeat_n(0_u8, BLOCK_SIZE));
    let a_nfo = b"cross-vol-a".to_vec();
    let b_nfo = b"cross-vol-b".to_vec();

    write_file(&src_a.join("Movie").join("video.bin"), &video_bytes);
    write_file(&src_a.join("Movie").join("empty.txt"), &[]);
    write_file(&src_a.join("a.nfo"), &a_nfo);
    write_file(&src_b.join("b.nfo"), &b_nfo);

    if let Err(err) = hardlink_confined_file(&src_a, "Movie/video.bin", &src_b, "Movie/video.bin") {
        panic!("hardlink src_b video failed: {err}");
    }
    if let Err(err) = hardlink_confined_file(&src_a, "Movie/empty.txt", &src_b, "Movie/empty.txt") {
        panic!("hardlink src_b empty failed: {err}");
    }
    if let Err(err) = hardlink_confined_file(&src_a, "Movie/video.bin", &external, "video.bin") {
        panic!("hardlink external video failed: {err}");
    }

    let ext_before = query_file_identity(&external, "video.bin")
        .unwrap_or_else(|e| panic!("ext before id: {e}"));
    assert_eq!(ext_before.link_count, 3);

    let entries = vec![
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "Movie/video.bin".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "Movie/video.bin".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "Movie/video.bin".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "Movie/video.bin".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "Movie/empty.txt".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "Movie/empty.txt".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "Movie/empty.txt".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "Movie/empty.txt".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_a.clone(),
            src_rel_path: "a.nfo".to_owned(),
            dst_root: dst_a.clone(),
            dst_rel_path: "a.nfo".to_owned(),
        },
        ClusterRelocateEntry {
            src_root: src_b.clone(),
            src_rel_path: "b.nfo".to_owned(),
            dst_root: dst_b.clone(),
            dst_rel_path: "b.nfo".to_owned(),
        },
    ];

    let expected_copied_bytes = u64::try_from(video_bytes.len())
        .unwrap_or(0)
        .saturating_add(u64::try_from(a_nfo.len()).unwrap_or(0))
        .saturating_add(u64::try_from(b_nfo.len()).unwrap_or(0));

    let report = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &entries,
        ClusterRelocateOptions {
            sparse: true,
            force_cross_volume_copy: true,
            prune_empty_src_dirs: true,
        },
    )
    .unwrap_or_else(|e| panic!("cross-volume fallback failed: {e}"));

    assert_eq!(report.unique_identities, 4);
    assert_eq!(report.cross_volume_copied, 4);
    assert_eq!(report.cross_volume_linked, 2);
    assert_eq!(report.same_volume_linked, 0);
    assert_eq!(report.bytes_copied, expected_copied_bytes);

    let dst_a_video = query_file_identity(&dst_a, "Movie/video.bin")
        .unwrap_or_else(|e| panic!("dst_a video id: {e}"));
    let dst_b_video = query_file_identity(&dst_b, "Movie/video.bin")
        .unwrap_or_else(|e| panic!("dst_b video id: {e}"));
    let ext_after =
        query_file_identity(&external, "video.bin").unwrap_or_else(|e| panic!("ext after id: {e}"));

    assert!(dst_a_video.same_identity(&dst_b_video));
    assert_eq!(dst_a_video.link_count, 2);
    assert_ne!(dst_a_video.key(), ext_after.key());
    assert_eq!(ext_after.key(), ext_before.key());
    assert_eq!(ext_after.link_count, 1);

    assert_eq!(
        std::fs::read(dst_a.join("Movie").join("video.bin")).ok(),
        Some(video_bytes.clone())
    );
    assert_eq!(
        std::fs::read(dst_b.join("Movie").join("video.bin")).ok(),
        Some(video_bytes.clone())
    );
    assert_eq!(
        std::fs::read(external.join("video.bin")).ok(),
        Some(video_bytes)
    );
    assert!(!src_a.join("Movie").join("video.bin").exists());
    assert!(!src_b.join("Movie").join("video.bin").exists());
}

#[test]
fn cluster_relocate_refuses_symlinks_reparse_traversal_and_unapproved_roots() {
    #[cfg(windows)]
    let mut base = TempClusterDir::new("confinement");
    #[cfg(not(windows))]
    let base = TempClusterDir::new("confinement");
    let approved = base.path().join("approved");
    let outside = base.path().join("outside");
    let src_root = approved.join("src");
    let dst_root = approved.join("dst");

    write_file(&src_root.join("good.bin"), b"good-payload");
    write_file(&outside.join("secret.bin"), b"outside-secret");

    // 1. Unapproved destination root must be rejected and NOT created on disk.
    let unapproved_dst = outside.join("should_not_exist");
    let unapproved_err = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &[ClusterRelocateEntry {
            src_root: src_root.clone(),
            src_rel_path: "good.bin".to_owned(),
            dst_root: unapproved_dst.clone(),
            dst_rel_path: "good.bin".to_owned(),
        }],
        ClusterRelocateOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("unapproved dst_root must fail"));
    assert!(matches!(
        unapproved_err,
        DiskError::PathConfinementViolation(_)
    ));
    assert!(!unapproved_dst.exists());

    // 2. Unapproved source root must be rejected.
    let unapproved_src_err = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &[ClusterRelocateEntry {
            src_root: outside.clone(),
            src_rel_path: "secret.bin".to_owned(),
            dst_root: dst_root.clone(),
            dst_rel_path: "secret.bin".to_owned(),
        }],
        ClusterRelocateOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("unapproved src_root must fail"));
    assert!(matches!(
        unapproved_src_err,
        DiskError::PathConfinementViolation(_)
    ));

    // 3. Relative traversal (`..`) and root `..` traversal must be rejected.
    for bad_rel in ["../outside/secret.bin", "sub/../../escape.bin", "/abs.bin"] {
        let err = relocate_cluster_files(
            std::slice::from_ref(&approved),
            &[ClusterRelocateEntry {
                src_root: src_root.clone(),
                src_rel_path: bad_rel.to_owned(),
                dst_root: dst_root.clone(),
                dst_rel_path: "out.bin".to_owned(),
            }],
            ClusterRelocateOptions::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("traversal '{bad_rel}' must fail"));
        assert!(matches!(err, DiskError::PathConfinementViolation(_)));
    }
    let parent_dir_err = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &[ClusterRelocateEntry {
            src_root: src_root.clone(),
            src_rel_path: "good.bin".to_owned(),
            dst_root: approved.join("..").join("outside").join("escaped"),
            dst_rel_path: "good.bin".to_owned(),
        }],
        ClusterRelocateOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("parent dir component in dst_root must fail"));
    assert!(matches!(
        parent_dir_err,
        DiskError::PathConfinementViolation(_)
    ));

    // 4. OS symlink / Windows NTFS junction escape checks.
    #[cfg(unix)]
    {
        let file_sym = src_root.join("sym.bin");
        if let Err(err) = std::os::unix::fs::symlink(outside.join("secret.bin"), &file_sym) {
            panic!("create file symlink failed: {err}");
        }
        let dir_sym_src = src_root.join("dir_sym");
        if let Err(err) = std::os::unix::fs::symlink(&outside, &dir_sym_src) {
            panic!("create dir symlink failed: {err}");
        }
        if let Err(err) = std::fs::create_dir_all(&dst_root) {
            panic!("mkdir dst_root failed: {err}");
        }
        let dir_sym_dst = dst_root.join("esc_dir");
        if let Err(err) = std::os::unix::fs::symlink(&outside, &dir_sym_dst) {
            panic!("create dst dir symlink failed: {err}");
        }

        assert!(matches!(
            query_file_identity(&src_root, "sym.bin"),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(matches!(
            relocate_cluster_files(
                std::slice::from_ref(&approved),
                &[ClusterRelocateEntry {
                    src_root: src_root.clone(),
                    src_rel_path: "sym.bin".to_owned(),
                    dst_root: dst_root.clone(),
                    dst_rel_path: "out.bin".to_owned(),
                }],
                ClusterRelocateOptions::default(),
            ),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(matches!(
            relocate_cluster_files(
                std::slice::from_ref(&approved),
                &[ClusterRelocateEntry {
                    src_root: src_root.clone(),
                    src_rel_path: "dir_sym/secret.bin".to_owned(),
                    dst_root: dst_root.clone(),
                    dst_rel_path: "out.bin".to_owned(),
                }],
                ClusterRelocateOptions::default(),
            ),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(matches!(
            relocate_cluster_files(
                std::slice::from_ref(&approved),
                &[ClusterRelocateEntry {
                    src_root: src_root.clone(),
                    src_rel_path: "good.bin".to_owned(),
                    dst_root: dst_root.clone(),
                    dst_rel_path: "esc_dir/pwned.bin".to_owned(),
                }],
                ClusterRelocateOptions::default(),
            ),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(!outside.join("pwned.bin").exists());
    }

    #[cfg(windows)]
    {
        if let Err(err) = std::fs::create_dir_all(&dst_root) {
            panic!("mkdir dst_root failed: {err}");
        }
        let junc_src = src_root.join("junc_src");
        let junc_dst = dst_root.join("junc_dst");
        for (junc, target) in [(&junc_src, &outside), (&junc_dst, &outside)] {
            let status = std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(junc)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap_or_else(|e| panic!("mklink /J failed: {e}"));
            assert!(status.success(), "mklink /J failed: {status:?}");
            base.track_junction(junc.clone());
        }

        assert!(matches!(
            query_file_identity(&src_root, "junc_src/secret.bin"),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(matches!(
            relocate_cluster_files(
                std::slice::from_ref(&approved),
                &[ClusterRelocateEntry {
                    src_root: src_root.clone(),
                    src_rel_path: "junc_src/secret.bin".to_owned(),
                    dst_root: dst_root.clone(),
                    dst_rel_path: "out.bin".to_owned(),
                }],
                ClusterRelocateOptions::default(),
            ),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(matches!(
            relocate_cluster_files(
                std::slice::from_ref(&approved),
                &[ClusterRelocateEntry {
                    src_root: src_root.clone(),
                    src_rel_path: "good.bin".to_owned(),
                    dst_root: dst_root.clone(),
                    dst_rel_path: "junc_dst/pwned.bin".to_owned(),
                }],
                ClusterRelocateOptions::default(),
            ),
            Err(DiskError::PathConfinementViolation(_))
        ));
        assert!(!outside.join("pwned.bin").exists());

        let file_sym = src_root.join("sym.bin");
        match std::os::windows::fs::symlink_file(outside.join("secret.bin"), &file_sym) {
            Ok(()) => {
                assert!(matches!(
                    query_file_identity(&src_root, "sym.bin"),
                    Err(DiskError::PathConfinementViolation(_))
                ));
            }
            Err(err) if err.raw_os_error() == Some(1314) => {}
            Err(err) => panic!("unexpected symlink_file error: {err}"),
        }
    }

    assert_eq!(
        std::fs::read(src_root.join("good.bin")).ok().as_deref(),
        Some(b"good-payload".as_slice())
    );
}

#[test]
fn cluster_relocate_refuses_existing_destination_and_conflicting_targets_without_clobbering() {
    for force_copy in [false, true] {
        let base = TempClusterDir::new(if force_copy {
            "noclobber-copy"
        } else {
            "noclobber-link"
        });
        let approved = base.path().join("approved");
        let src_a = approved.join("src_a");
        let src_b = approved.join("src_b");
        let dst_a = approved.join("dst_a");
        let dst_b = approved.join("dst_b");

        write_file(
            &src_a.join("Movie").join("video.bin"),
            b"cluster-video-bytes",
        );
        if let Err(err) =
            hardlink_confined_file(&src_a, "Movie/video.bin", &src_b, "Movie/video.bin")
        {
            panic!("hardlink src_b failed: {err}");
        }
        write_file(
            &dst_b.join("Movie").join("video.bin"),
            b"existing-user-file",
        );

        let err = relocate_cluster_files(
            std::slice::from_ref(&approved),
            &[
                ClusterRelocateEntry {
                    src_root: src_a.clone(),
                    src_rel_path: "Movie/video.bin".to_owned(),
                    dst_root: dst_a.clone(),
                    dst_rel_path: "Movie/video.bin".to_owned(),
                },
                ClusterRelocateEntry {
                    src_root: src_b.clone(),
                    src_rel_path: "Movie/video.bin".to_owned(),
                    dst_root: dst_b.clone(),
                    dst_rel_path: "Movie/video.bin".to_owned(),
                },
            ],
            ClusterRelocateOptions {
                sparse: true,
                force_cross_volume_copy: force_copy,
                prune_empty_src_dirs: true,
            },
        )
        .err()
        .unwrap_or_else(|| panic!("existing destination must fail with AlreadyExists"));
        assert!(matches!(
            err,
            DiskError::Io {
                kind: ErrorKind::AlreadyExists,
                ..
            }
        ));
        assert_eq!(
            std::fs::read(dst_b.join("Movie").join("video.bin"))
                .ok()
                .as_deref(),
            Some(b"existing-user-file".as_slice())
        );
        assert!(!dst_a.join("Movie").join("video.bin").exists());
        assert_eq!(
            query_file_identity(&src_a, "Movie/video.bin")
                .map(|id| id.link_count)
                .ok(),
            Some(2)
        );
    }

    // Distinct source files targeting the same destination path must fail cleanly.
    let base = TempClusterDir::new("conflict-targets");
    let approved = base.path().join("approved");
    let src_a = approved.join("src_a");
    let src_b = approved.join("src_b");
    let dst = approved.join("dst");
    write_file(&src_a.join("one.bin"), b"one");
    write_file(&src_b.join("two.bin"), b"two");

    let conflict_err = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &[
            ClusterRelocateEntry {
                src_root: src_a.clone(),
                src_rel_path: "one.bin".to_owned(),
                dst_root: dst.clone(),
                dst_rel_path: "same.bin".to_owned(),
            },
            ClusterRelocateEntry {
                src_root: src_b.clone(),
                src_rel_path: "two.bin".to_owned(),
                dst_root: dst.clone(),
                dst_rel_path: "same.bin".to_owned(),
            },
        ],
        ClusterRelocateOptions::default(),
    )
    .err()
    .unwrap_or_else(|| panic!("conflicting targets must fail"));
    assert!(matches!(
        conflict_err,
        DiskError::Io {
            kind: ErrorKind::AlreadyExists,
            ..
        }
    ));
    assert!(!dst.exists());

    // Duplicate identical entry + no-op entry behave deterministically.
    let noop_report = relocate_cluster_files(
        std::slice::from_ref(&approved),
        &[
            ClusterRelocateEntry {
                src_root: src_a.clone(),
                src_rel_path: "one.bin".to_owned(),
                dst_root: src_a.clone(),
                dst_rel_path: "one.bin".to_owned(),
            },
            ClusterRelocateEntry {
                src_root: src_a.clone(),
                src_rel_path: "one.bin".to_owned(),
                dst_root: dst.clone(),
                dst_rel_path: "moved_one.bin".to_owned(),
            },
            ClusterRelocateEntry {
                src_root: src_a.clone(),
                src_rel_path: "one.bin".to_owned(),
                dst_root: dst.clone(),
                dst_rel_path: "moved_one.bin".to_owned(),
            },
        ],
        ClusterRelocateOptions::default(),
    )
    .unwrap_or_else(|e| panic!("duplicate/noop relocate failed: {e}"));
    assert_eq!(noop_report.unchanged, 1);
    assert_eq!(noop_report.same_volume_linked, 1);
    assert_eq!(
        std::fs::read(dst.join("moved_one.bin")).ok().as_deref(),
        Some(b"one".as_slice())
    );
}

#[test]
fn os_storage_backend_closes_fds_and_relocates_cluster_cleanly() {
    let base = TempClusterDir::new("backend-relocate");
    let approved = base.path().join("approved");
    let src_a = approved.join("tor_a");
    let src_b = approved.join("tor_b");
    let dst_a = approved.join("moved_a");
    let dst_b = approved.join("moved_b");

    let payload = prng_bytes(0xBEEF, BLOCK_SIZE);
    write_file(&src_a.join("file.bin"), &payload);
    if let Err(err) = hardlink_confined_file(&src_a, "file.bin", &src_b, "file.bin") {
        panic!("hardlink src_b failed: {err}");
    }

    let layout_a = TorrentStorageLayout::new_v1(
        TorrentId(101),
        src_a.display().to_string(),
        u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
        vec![FileLayoutEntry {
            rel_path: "file.bin".to_owned(),
            len: u64::try_from(BLOCK_SIZE).unwrap_or(16_384),
            is_pad: false,
            priority: 1,
        }],
        vec![[0_u8; 20]],
    )
    .unwrap_or_else(|e| panic!("layout_a: {e}"));

    let layout_b = TorrentStorageLayout::new_v1(
        TorrentId(102),
        src_b.display().to_string(),
        u32::try_from(BLOCK_SIZE).unwrap_or(16_384),
        vec![FileLayoutEntry {
            rel_path: "file.bin".to_owned(),
            len: u64::try_from(BLOCK_SIZE).unwrap_or(16_384),
            is_pad: false,
            priority: 1,
        }],
        vec![[0_u8; 20]],
    )
    .unwrap_or_else(|e| panic!("layout_b: {e}"));

    let backend = OsStorageBackend::new(8, OsCacheMode::Auto, false);
    let mut buf = vec![0_u8; BLOCK_SIZE];
    backend
        .read_exact(&layout_a, 0, 0, &mut buf)
        .unwrap_or_else(|e| panic!("read_exact layout_a: {e}"));
    backend
        .read_exact(&layout_b, 0, 0, &mut buf)
        .unwrap_or_else(|e| panic!("read_exact layout_b: {e}"));
    assert_eq!(backend.open_fds(), 2);

    let orig_id = backend
        .query_file_identity(&src_a, "file.bin")
        .unwrap_or_else(|e| panic!("backend query_file_identity: {e}"));

    let report = backend
        .relocate_cluster_files(
            &[TorrentId(101), TorrentId(102)],
            std::slice::from_ref(&approved),
            &[
                ClusterRelocateEntry {
                    src_root: src_a.clone(),
                    src_rel_path: "file.bin".to_owned(),
                    dst_root: dst_a.clone(),
                    dst_rel_path: "file.bin".to_owned(),
                },
                ClusterRelocateEntry {
                    src_root: src_b.clone(),
                    src_rel_path: "file.bin".to_owned(),
                    dst_root: dst_b.clone(),
                    dst_rel_path: "file.bin".to_owned(),
                },
            ],
            ClusterRelocateOptions::default(),
        )
        .unwrap_or_else(|e| panic!("backend relocate_cluster_files: {e}"));

    assert_eq!(backend.open_fds(), 0);
    assert_eq!(report.unique_identities, 1);
    assert_eq!(report.same_volume_linked, 2);

    let id_a = backend
        .query_file_identity(&dst_a, "file.bin")
        .unwrap_or_else(|e| panic!("query dst_a: {e}"));
    let id_b = backend
        .query_file_identity(&dst_b, "file.bin")
        .unwrap_or_else(|e| panic!("query dst_b: {e}"));
    assert_eq!(id_a.key(), orig_id.key());
    assert_eq!(id_b.key(), orig_id.key());
    assert_eq!(id_a.link_count, 2);
    assert_eq!(std::fs::read(dst_a.join("file.bin")).ok(), Some(payload));

    backend.shutdown();
}
