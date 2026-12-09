//! Audit regressions for the isolated scanner snapshot and the Mark-of-the-Web extension list.
//!
//! Kept in a dedicated file (included from `scanner.rs` under `#[cfg(test)]`) because the
//! snapshot helpers are private to the scanner module.

use super::*;

/// Deterministic xorshift64* byte stream so snapshot integrity is never checked with a uniform
/// fill pattern.
fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        for b in word.to_le_bytes() {
            if out.len() < len {
                out.push(b);
            }
        }
    }
    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn fresh_test_root(tag: &str) -> PathBuf {
    // The OS temp dir (not the repo tree) so Unix permission bits are real even when the
    // checkout lives on a filesystem that does not store them.
    let root = std::env::temp_dir().join(format!(
        "diskrete-scanner-audit-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    assert!(std::fs::create_dir_all(&root).is_ok());
    root
}

#[test]
fn snapshot_uses_a_fresh_exclusive_directory_and_ignores_a_planted_shared_one() {
    let root = fresh_test_root("exclusive");
    let torrent_root = root.join("torrent");
    let temp_base = root.join("tmp");
    assert!(std::fs::create_dir_all(&torrent_root).is_ok());
    assert!(std::fs::create_dir_all(&temp_base).is_ok());

    // Another local user pre-creates the old, predictable shared staging directory.
    let planted = temp_base.join("diskrete-scan-staging");
    assert!(std::fs::create_dir_all(&planted).is_ok());

    // Larger than one read chunk so the copy loop is exercised across chunk boundaries.
    let payload = prng_bytes(
        0xA11C_E5ED,
        READ_CHUNK_BYTES.saturating_mul(2).saturating_add(4_097),
    );
    assert!(std::fs::write(torrent_root.join("Setup.exe"), &payload).is_ok());

    let (pinned, _) = bt_disk::path::open_confined_file(&torrent_root, "Setup.exe", false, false)
        .unwrap_or_else(|e| panic!("open_confined_file failed: {e}"));
    let snap = create_isolated_scan_snapshot_in(&temp_base, pinned, "Setup.exe")
        .unwrap_or_else(|e| panic!("snapshot creation failed: {e}"));

    let snap_dir = snap.dir.clone();
    let snap_path = snap.path.clone();
    assert_eq!(snap_path.parent(), Some(snap_dir.as_path()));
    assert_eq!(snap_dir.parent(), Some(temp_base.as_path()));
    assert_ne!(
        snap_dir, planted,
        "snapshot must never be staged in the predictable shared directory"
    );
    let planted_entries = std::fs::read_dir(&planted).map_or(usize::MAX, Iterator::count);
    assert_eq!(
        planted_entries, 0,
        "nothing may be written into a pre-existing directory"
    );

    let copied = std::fs::read(&snap_path).unwrap_or_default();
    assert_eq!(copied.len(), payload.len());
    assert_eq!(sha256(&copied), sha256(&payload));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let dir_mode = std::fs::metadata(&snap_dir).map_or(0, |m| m.permissions().mode() & 0o777);
        let file_mode = std::fs::metadata(&snap_path).map_or(0, |m| m.permissions().mode() & 0o777);
        assert_eq!(dir_mode, 0o700, "per-scan directory must be owner-only");
        assert_eq!(file_mode, 0o600, "snapshot must be owner-only");
    }

    drop(snap);
    assert!(!snap_path.exists(), "snapshot file must be removed on drop");
    assert!(
        !snap_dir.exists(),
        "per-scan directory must be removed on drop"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn exclusive_scan_dir_refuses_any_preexisting_path() {
    let root = fresh_test_root("preexisting");

    assert!(std::fs::create_dir_all(root.join("taken-dir")).is_ok());
    let err = create_exclusive_scan_dir(&root, "taken-dir")
        .err()
        .map(|e| e.kind());
    assert_eq!(err, Some(std::io::ErrorKind::AlreadyExists));

    assert!(std::fs::write(root.join("taken-file"), prng_bytes(7, 64)).is_ok());
    let err = create_exclusive_scan_dir(&root, "taken-file")
        .err()
        .map(|e| e.kind());
    assert_eq!(err, Some(std::io::ErrorKind::AlreadyExists));

    let fresh = create_exclusive_scan_dir(&root, "fresh")
        .unwrap_or_else(|e| panic!("fresh directory must be creatable: {e}"));
    assert!(fresh.is_dir());
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn exclusive_scan_dir_refuses_a_planted_symlink() {
    let root = fresh_test_root("symlink");
    let attacker_dir = root.join("attacker-owned");
    assert!(std::fs::create_dir_all(&attacker_dir).is_ok());
    assert!(std::os::unix::fs::symlink(&attacker_dir, root.join("redirect")).is_ok());

    let err = create_exclusive_scan_dir(&root, "redirect")
        .err()
        .map(|e| e.kind());
    assert_eq!(
        err,
        Some(std::io::ErrorKind::AlreadyExists),
        "a symlink planted at the staging path must be refused, not followed"
    );
    let entries = std::fs::read_dir(&attacker_dir).map_or(usize::MAX, Iterator::count);
    assert_eq!(
        entries, 0,
        "nothing may be created through the planted symlink"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn oversized_scan_target_is_rejected_before_any_staging_directory_exists() {
    let root = fresh_test_root("oversize");
    let torrent_root = root.join("torrent");
    let temp_base = root.join("tmp");
    assert!(std::fs::create_dir_all(&torrent_root).is_ok());
    assert!(std::fs::create_dir_all(&temp_base).is_ok());

    // Sparse file one byte over the cap: costs no real disk space, but must be refused up front.
    let big = std::fs::File::create(torrent_root.join("huge.iso"))
        .unwrap_or_else(|e| panic!("create failed: {e}"));
    assert!(
        big.set_len(MAX_SCAN_SNAPSHOT_BYTES.saturating_add(1))
            .is_ok()
    );
    drop(big);

    let (pinned, _) = bt_disk::path::open_confined_file(&torrent_root, "huge.iso", false, false)
        .unwrap_or_else(|e| panic!("open_confined_file failed: {e}"));
    assert!(create_isolated_scan_snapshot_in(&temp_base, pinned, "huge.iso").is_err());
    let leftovers = std::fs::read_dir(&temp_base).map_or(usize::MAX, Iterator::count);
    assert_eq!(
        leftovers, 0,
        "a rejected scan must leave nothing behind in the temp dir"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn mark_of_the_web_covers_containers_office_documents_and_app_packages() {
    // Containers and documents are how a zone-less payload reaches the user: Windows can only
    // propagate / honour the zone mark if the downloaded container itself carries one.
    for rel in [
        "Movie.2024.1080p.zip",
        "pack/Extras.rar",
        "pack/Bonus.7z",
        "Invoice.docm",
        "Budget.xlsm",
        "Deck.pptm",
        "Readme.doc",
        "Addin.xll",
        "Help.chm",
        "Player.msix",
        "Player.appinstaller",
        "Fix.diagcab",
        "Docs.library-ms",
        "Open.settingcontent-ms",
        "Codec.wsc",
        // Trailing dots/spaces are stripped by Windows, so they must not hide the extension.
        "Setup.zip. ",
        "LOUD.ZIP",
    ] {
        assert!(
            is_motw_risky_extension(rel),
            "{rel} must receive Mark-of-the-Web"
        );
    }
    for rel in [
        "Movie.mkv",
        "Song.flac",
        "Cover.jpg",
        "Subs.srt",
        "notes.txt",
        "noext",
    ] {
        assert!(!is_motw_risky_extension(rel), "{rel} must not be stamped");
    }
}

#[test]
fn mark_of_the_web_restamp_skips_missing_roots_and_counts_only_stamped_files() {
    let root = fresh_test_root("restamp");
    let missing = root.join("does-not-exist");
    assert_eq!(
        apply_mark_of_the_web_to_files(&missing, &["Setup.exe".to_owned()]),
        0
    );

    assert!(std::fs::write(root.join("Setup.exe"), prng_bytes(11, 2_048)).is_ok());
    assert!(std::fs::write(root.join("Movie.mkv"), prng_bytes(13, 2_048)).is_ok());
    let rels = vec![
        "Setup.exe".to_owned(),
        "Movie.mkv".to_owned(),
        "../escape.exe".to_owned(),
        "Absent.exe".to_owned(),
    ];
    #[cfg_attr(not(windows), allow(unused_variables))]
    let stamped = apply_mark_of_the_web_to_files(&root, &rels);
    #[cfg(windows)]
    {
        // Universal URL-free MOTW stamps both newly downloaded Setup.exe and Movie.mkv at the new root.
        let ads_exe = std::fs::read_to_string(format!(
            "{}:Zone.Identifier",
            root.join("Setup.exe").display()
        ));
        let ads_mkv = std::fs::read_to_string(format!(
            "{}:Zone.Identifier",
            root.join("Movie.mkv").display()
        ));
        if stamped == 2 {
            assert_eq!(
                ads_exe.ok().as_deref(),
                Some("[ZoneTransfer]\r\nZoneId=3\r\n")
            );
            assert_eq!(
                ads_mkv.ok().as_deref(),
                Some("[ZoneTransfer]\r\nZoneId=3\r\n")
            );
        } else {
            // Filesystem without alternate data streams (FAT/exFAT): nothing can be stamped.
            assert_eq!(stamped, 0);
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    assert_eq!(stamped, 0);
    let _ = std::fs::remove_dir_all(&root);
}
