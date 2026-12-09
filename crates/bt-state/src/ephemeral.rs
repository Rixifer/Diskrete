//! Ephemeral / private session mode (`EphemeralStateStore`) guaranteeing zero
//! SQLite DB, WAL, or vault files written to disk during or after session lifecycle.

use std::collections::BTreeMap;

use parking_lot::RwLock;

use bt_metainfo::TorrentId;
use bt_sim::BoxFuture;

use crate::codec::validate_and_normalize_record;
use crate::vault::{SecretVault, VaultKey};
use crate::{StateError, StateStore, TorrentResumeRecord};

/// In-memory-only [`StateStore`] implementation (`is_ephemeral() == true`).
///
/// Guarantees **zero** SQLite DB, WAL, or vault files ever touch disk while
/// preserving full resume validation, path re-sanitization, and encrypted
/// in-memory secret storage (zeroized on drop).
#[derive(Debug)]
pub struct EphemeralStateStore {
    torrents: RwLock<BTreeMap<TorrentId, TorrentResumeRecord>>,
    meta: RwLock<BTreeMap<String, Vec<u8>>>,
    vault: SecretVault,
}

impl EphemeralStateStore {
    /// Creates an unlocked ephemeral in-memory state store with an ephemeral CSPRNG key.
    pub fn new() -> Result<Self, StateError> {
        let key = VaultKey::generate()?;
        Ok(Self {
            torrents: RwLock::new(BTreeMap::new()),
            meta: RwLock::new(BTreeMap::new()),
            vault: SecretVault::new_in_memory(Some(key)),
        })
    }

    /// Creates an ephemeral in-memory state store whose secret vault starts locked.
    #[must_use]
    pub fn new_locked() -> Self {
        Self {
            torrents: RwLock::new(BTreeMap::new()),
            meta: RwLock::new(BTreeMap::new()),
            vault: SecretVault::new_in_memory(None),
        }
    }

    /// Locks the in-memory secret vault and zeroizes the ephemeral key.
    pub fn lock_vault(&self) {
        self.vault.lock();
    }

    /// Unlocks the in-memory secret vault using `key`.
    pub fn unlock_vault(&self, key: VaultKey) {
        self.vault.unlock(key);
    }

    /// Returns `true` if the in-memory secret vault is locked.
    #[must_use]
    pub fn is_vault_locked(&self) -> bool {
        self.vault.is_locked()
    }
}

impl StateStore for EphemeralStateStore {
    fn is_ephemeral(&self) -> bool {
        true
    }

    fn save_torrent(&self, record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>> {
        let record = record.clone();
        Box::pin(async move {
            let clean = validate_and_normalize_record(&record)?;
            self.torrents.write().insert(clean.id, clean);
            Ok(())
        })
    }

    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>> {
        Box::pin(async move {
            let guard = self.torrents.read();
            let mut out = Vec::with_capacity(guard.len());
            for rec in guard.values() {
                out.push(validate_and_normalize_record(rec)?);
            }
            Ok(out)
        })
    }

    fn remove_torrent(&self, id: TorrentId) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async move {
            self.torrents.write().remove(&id);
            Ok(())
        })
    }

    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async move { Ok(()) })
    }

    fn store_secret<'a>(
        &'a self,
        key: &'a str,
        secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move { self.vault.store_secret(key, secret) })
    }

    fn load_secret<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move { self.vault.load_secret(key) })
    }

    fn delete_secret<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move { self.vault.remove_secret(key).map(|_| ()) })
    }

    fn list_secret_keys(&self) -> BoxFuture<'_, Result<Vec<String>, StateError>> {
        Box::pin(async move { Ok(self.vault.list_keys()) })
    }

    fn save_meta<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            self.meta.write().insert(key.to_owned(), value.to_vec());
            Ok(())
        })
    }

    fn load_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move { Ok(self.meta.read().get(key).cloned()) })
    }

    fn delete_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            self.meta.write().remove(key);
            Ok(())
        })
    }
}
