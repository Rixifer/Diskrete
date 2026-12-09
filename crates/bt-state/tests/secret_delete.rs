//! Regressions for the `StateStore` secret-deletion and secret-listing API
//! (`delete_secret` / `list_secret_keys`) on SQLite, ephemeral, and default trait impls.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bt_metainfo::TorrentId;
use bt_sim::BoxFuture;
use bt_state::{
    EphemeralStateStore, SqliteStateStore, StateError, StateStore, StateStoreConfig,
    TorrentResumeRecord, VaultKey,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "bt_state_secret_del_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap_or_else(|e| panic!("temp dir create failed: {e}"));
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_delete_secret_removes_row_is_idempotent_and_survives_reopen() {
    let tmp = TempDir::new("sqlite_delete");
    let db_path = tmp.0.join("state.db");
    let key = VaultKey::from_bytes([0x42_u8; 32]);

    {
        let store =
            SqliteStateStore::open(StateStoreConfig::with_key(db_path.clone(), key.clone()))
                .unwrap_or_else(|e| panic!("open failed: {e}"));
        store
            .store_secret("torrent_trackers:7", b"passkey-payload")
            .await
            .unwrap_or_else(|e| panic!("store failed: {e}"));
        store
            .store_secret("rss.cookie", b"other")
            .await
            .unwrap_or_else(|e| panic!("store failed: {e}"));

        let mut names = store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list failed: {e}"));
        names.sort();
        assert_eq!(
            names,
            vec!["rss.cookie".to_owned(), "torrent_trackers:7".to_owned()]
        );

        store
            .delete_secret("torrent_trackers:7")
            .await
            .unwrap_or_else(|e| panic!("delete failed: {e}"));
        assert_eq!(
            store
                .load_secret("torrent_trackers:7")
                .await
                .unwrap_or_else(|e| panic!("load failed: {e}")),
            None
        );
        // Deleting an absent secret is not an error.
        store
            .delete_secret("torrent_trackers:7")
            .await
            .unwrap_or_else(|e| panic!("idempotent delete failed: {e}"));
        store
            .delete_secret("never_existed")
            .await
            .unwrap_or_else(|e| panic!("absent delete failed: {e}"));

        assert_eq!(
            store
                .list_secret_keys()
                .await
                .unwrap_or_else(|e| panic!("list failed: {e}")),
            vec!["rss.cookie".to_owned()]
        );
        store
            .checkpoint_flush()
            .await
            .unwrap_or_else(|e| panic!("checkpoint failed: {e}"));
    }

    let reopened = SqliteStateStore::open(StateStoreConfig::with_key(db_path, key))
        .unwrap_or_else(|e| panic!("reopen failed: {e}"));
    assert_eq!(
        reopened
            .load_secret("torrent_trackers:7")
            .await
            .unwrap_or_else(|e| panic!("load after reopen failed: {e}")),
        None,
        "a deleted secret must not come back after a reopen"
    );
    assert_eq!(
        reopened
            .load_secret("rss.cookie")
            .await
            .unwrap_or_else(|e| panic!("load other failed: {e}"))
            .as_deref(),
        Some(b"other".as_slice())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_delete_secret_fails_closed_when_vault_locked() {
    let tmp = TempDir::new("sqlite_locked");
    let db_path = tmp.0.join("state.db");
    let key = VaultKey::from_bytes([0x17_u8; 32]);
    let store = SqliteStateStore::open(StateStoreConfig::with_key(db_path, key.clone()))
        .unwrap_or_else(|e| panic!("open failed: {e}"));
    store
        .store_secret("torrent_trackers:9", b"keep-me")
        .await
        .unwrap_or_else(|e| panic!("store failed: {e}"));

    store.lock_vault();
    assert_eq!(
        store.delete_secret("torrent_trackers:9").await,
        Err(StateError::VaultLocked)
    );
    // Names stay listable while locked (never values).
    assert_eq!(
        store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list failed: {e}")),
        vec!["torrent_trackers:9".to_owned()]
    );

    store.unlock_vault(key);
    assert_eq!(
        store
            .load_secret("torrent_trackers:9")
            .await
            .unwrap_or_else(|e| panic!("load failed: {e}"))
            .as_deref(),
        Some(b"keep-me".as_slice()),
        "a locked-vault delete attempt must not remove the secret"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_secret_names_are_listed_but_values_never_hit_disk_in_plaintext() {
    let tmp = TempDir::new("sqlite_plain");
    let db_path = tmp.0.join("state.db");
    let secret = b"PLAINTEXT_PASSKEY_MUST_NOT_APPEAR_0123456789";
    {
        let store = SqliteStateStore::open(StateStoreConfig::with_key(
            db_path.clone(),
            VaultKey::from_bytes([0x33_u8; 32]),
        ))
        .unwrap_or_else(|e| panic!("open failed: {e}"));
        store
            .store_secret("torrent_trackers:3", secret)
            .await
            .unwrap_or_else(|e| panic!("store failed: {e}"));
        store
            .delete_secret("torrent_trackers:3")
            .await
            .unwrap_or_else(|e| panic!("delete failed: {e}"));
        store
            .checkpoint_flush()
            .await
            .unwrap_or_else(|e| panic!("checkpoint failed: {e}"));
    }
    for name in ["state.db", "state.db-wal"] {
        if let Ok(bytes) = std::fs::read(tmp.0.join(name)) {
            assert!(
                !contains_bytes(&bytes, secret),
                "secret plaintext leaked into {name}"
            );
        }
    }
}

#[tokio::test]
async fn ephemeral_delete_secret_and_list_secret_keys() {
    let store = EphemeralStateStore::new().unwrap_or_else(|e| panic!("ephemeral init: {e}"));
    store
        .store_secret("a", b"1")
        .await
        .unwrap_or_else(|e| panic!("store a: {e}"));
    store
        .store_secret("b", b"2")
        .await
        .unwrap_or_else(|e| panic!("store b: {e}"));
    assert_eq!(
        store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list: {e}")),
        vec!["a".to_owned(), "b".to_owned()]
    );
    store
        .delete_secret("a")
        .await
        .unwrap_or_else(|e| panic!("delete a: {e}"));
    store
        .delete_secret("a")
        .await
        .unwrap_or_else(|e| panic!("idempotent delete a: {e}"));
    assert_eq!(
        store
            .load_secret("a")
            .await
            .unwrap_or_else(|e| panic!("load a: {e}")),
        None
    );
    assert_eq!(
        store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("list: {e}")),
        vec!["b".to_owned()]
    );

    let locked = EphemeralStateStore::new_locked();
    assert_eq!(
        locked.delete_secret("a").await,
        Err(StateError::VaultLocked)
    );
}

/// A store that only implements the required trait methods (as third-party/test doubles do).
struct MinimalStore;

impl StateStore for MinimalStore {
    fn is_ephemeral(&self) -> bool {
        false
    }

    fn save_torrent(&self, _record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn remove_torrent(&self, _id: TorrentId) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn store_secret<'a>(
        &'a self,
        _key: &'a str,
        _secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn load_secret<'a>(
        &'a self,
        _key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async { Ok(None) })
    }
}

#[tokio::test]
async fn default_trait_delete_secret_reports_unsupported_instead_of_pretending_success() {
    let store = MinimalStore;
    assert!(
        matches!(
            store.delete_secret("torrent_trackers:1").await,
            Err(StateError::DbError(_))
        ),
        "a store without deletion support must not claim the secret was deleted"
    );
    assert_eq!(
        store
            .list_secret_keys()
            .await
            .unwrap_or_else(|e| panic!("default list failed: {e}")),
        Vec::<String>::new()
    );
}
