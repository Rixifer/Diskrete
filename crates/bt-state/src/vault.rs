//! Owner-restricted (`0600` POSIX mode) `ChaCha20Poly1305` encrypted secret vault.
//!
//! Encrypts tracker passkeys, proxy passwords, SMTP/API tokens with a random
//! 96-bit nonce per secret and domain-separated AAD keyed by the secret name.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use parking_lot::RwLock;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::StateError;
use crate::safety::{
    create_private_file_0600, ensure_private_dir, open_private_file_0600,
    restrict_existing_file_0600,
};

const VAULT_DOMAIN_AAD: &[u8] = b"bt-state.vault.v1";
const VAULT_FILE_MAGIC: &[u8; 8] = b"BTVLT01\0";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const POLY1305_TAG_LEN: usize = 16;

/// 256-bit AEAD master key for encrypting local secrets (`ZeroizeOnDrop`, redacted `Debug`).
#[derive(Clone)]
pub struct VaultKey {
    bytes: Zeroizing<[u8; KEY_LEN]>,
}

impl Zeroize for VaultKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for VaultKey {}

impl VaultKey {
    /// Generates a fresh cryptographically random 256-bit key using OS CSPRNG.
    pub fn generate() -> Result<Self, StateError> {
        let mut bytes = Zeroizing::new([0_u8; KEY_LEN]);
        getrandom::fill(&mut *bytes).map_err(|_| StateError::VaultCryptoError)?;
        Ok(Self { bytes })
    }

    /// Wraps an explicit 32-byte key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Borrows the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Loads a 32-byte master key from `path`, or atomically creates one (`0600` POSIX) if absent.
    /// Atomically loads a 32-byte master key from `path`, or writes a temp file and promotes it
    /// via `rename_confined_noreplace` (`0600` / owner-only NTFS DACL) without clobbering racers.
    pub fn load_or_create_keyfile(path: &Path) -> Result<Self, StateError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;

        // Fast path: keyfile already exists -> verify ACL and read into Zeroizing buffer.
        if std::fs::symlink_metadata(path).is_ok() {
            restrict_existing_file_0600(path)?;
            let mut file = open_private_file_0600(path, false, false)?;
            let mut raw = Zeroizing::new(Vec::with_capacity(KEY_LEN));
            file.read_to_end(&mut raw).map_err(|e| {
                StateError::DbError(format!(
                    "failed to read vault keyfile {}: {e}",
                    path.display()
                ))
            })?;
            let mut bytes = Zeroizing::new([0_u8; KEY_LEN]);
            let slice: &[u8; KEY_LEN] = raw
                .as_slice()
                .try_into()
                .map_err(|_| StateError::VaultCryptoError)?;
            bytes.copy_from_slice(slice);
            return Ok(Self { bytes });
        }

        let Some(target_name) = path.file_name() else {
            return Err(StateError::DbError(format!(
                "vault keyfile path has no filename: {}",
                path.display()
            )));
        };
        let mut nonce_suffix = [0_u8; 8];
        getrandom::fill(&mut nonce_suffix).map_err(|_| StateError::VaultCryptoError)?;
        let tmp_name_str = format!(
            ".{}.tmp.{}.{:016x}",
            target_name.to_string_lossy(),
            std::process::id(),
            u64::from_le_bytes(nonce_suffix)
        );
        let tmp_path = parent.join(&tmp_name_str);

        let key = Self::generate()?;
        {
            let mut file = create_private_file_0600(&tmp_path).map_err(|err| {
                StateError::DbError(format!(
                    "failed to create staged vault keyfile {}: {err}",
                    tmp_path.display()
                ))
            })?;
            if let Err(err) = file
                .write_all(key.as_bytes())
                .and_then(|()| file.sync_all())
            {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(StateError::DbError(format!(
                    "failed to write staged vault keyfile {}: {err}",
                    tmp_path.display()
                )));
            }
        }
        if let Err(err) = restrict_existing_file_0600(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        let canon_parent = std::fs::canonicalize(parent).map_err(|err| {
            let _ = std::fs::remove_file(&tmp_path);
            StateError::DbError(format!(
                "failed to canonicalize vault dir {}: {err}",
                parent.display()
            ))
        })?;
        match bt_sys::fs::rename_confined_noreplace(
            &canon_parent,
            &[],
            std::ffi::OsStr::new(&tmp_name_str),
            &canon_parent,
            &[],
            target_name,
        ) {
            Ok(()) => {
                restrict_existing_file_0600(path)?;
                Ok(key)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&tmp_path);
                restrict_existing_file_0600(path)?;
                let mut file = open_private_file_0600(path, false, false)?;
                let mut raw = Zeroizing::new(Vec::with_capacity(KEY_LEN));
                file.read_to_end(&mut raw).map_err(|e| {
                    StateError::DbError(format!(
                        "failed to read vault keyfile {}: {e}",
                        path.display()
                    ))
                })?;
                let mut bytes = Zeroizing::new([0_u8; KEY_LEN]);
                let slice: &[u8; KEY_LEN] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| StateError::VaultCryptoError)?;
                bytes.copy_from_slice(slice);
                Ok(Self { bytes })
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(StateError::DbError(format!(
                    "failed to commit vault keyfile {}: {err}",
                    path.display()
                )))
            }
        }
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

impl PartialEq for VaultKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0_u8;
        for (&a, &b) in self.bytes.iter().zip(other.bytes.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for VaultKey {}

/// Validates a secret key identifier before encrypting or storing.
pub(crate) fn validate_secret_key(secret_name: &str) -> Result<(), StateError> {
    if secret_name.is_empty() || secret_name.len() > 512 {
        return Err(StateError::DbError(
            "secret key length must be 1..=512 bytes".to_owned(),
        ));
    }
    if secret_name
        .chars()
        .any(|ch| (ch as u32) < 0x20 || (ch as u32) == 0x7F)
    {
        return Err(StateError::DbError(
            "secret key contains forbidden control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Builds domain-separated Additional Authenticated Data bound strictly to `secret_name`.
#[must_use]
pub(crate) fn build_secret_aad(secret_name: &str) -> Vec<u8> {
    let name_bytes = secret_name.as_bytes();
    let len_u32 = u32::try_from(name_bytes.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(
        VAULT_DOMAIN_AAD
            .len()
            .saturating_add(4)
            .saturating_add(name_bytes.len()),
    );
    aad.extend_from_slice(VAULT_DOMAIN_AAD);
    aad.extend_from_slice(&len_u32.to_be_bytes());
    aad.extend_from_slice(name_bytes);
    aad
}

struct ZeroizingCipherKey(Key);

impl Drop for ZeroizingCipherKey {
    fn drop(&mut self) {
        let bytes: &mut [u8] = &mut self.0;
        zeroize::Zeroize::zeroize(bytes);
    }
}

/// Encrypts `plaintext` using `ChaCha20Poly1305` with a fresh random 96-bit nonce and
/// domain-separated AAD bound to `secret_name`. Returns `(nonce_bytes, ciphertext_with_tag)`.
pub fn encrypt_secret(
    key: &VaultKey,
    secret_name: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), StateError> {
    validate_secret_key(secret_name)?;
    let mut nonce_bytes = Zeroizing::new([0_u8; NONCE_LEN]);
    getrandom::fill(&mut *nonce_bytes).map_err(|_| StateError::VaultCryptoError)?;

    let cipher_key = ZeroizingCipherKey(Key::from(*key.as_bytes()));
    let cipher = ChaCha20Poly1305::new(&cipher_key.0);
    let nonce = Nonce::from(*nonce_bytes);
    let aad = Zeroizing::new(build_secret_aad(secret_name));

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| StateError::VaultCryptoError)?;

    Ok((nonce_bytes.to_vec(), ciphertext))
}

/// Decrypts and authenticates `(nonce_bytes, ciphertext_with_tag)` using `key` and
/// domain-separated AAD bound to `secret_name`. Returns `StateError::VaultCryptoError`
/// on wrong key, modified AAD/key name, or tampered ciphertext/nonce/tag.
pub fn decrypt_secret(
    key: &VaultKey,
    secret_name: &str,
    nonce_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, StateError> {
    validate_secret_key(secret_name)?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| StateError::VaultCryptoError)?;
    if ciphertext.len() < POLY1305_TAG_LEN {
        return Err(StateError::VaultCryptoError);
    }

    let cipher_key = ZeroizingCipherKey(Key::from(*key.as_bytes()));
    let cipher = ChaCha20Poly1305::new(&cipher_key.0);
    let nonce = Nonce::from(nonce_arr);
    let aad = Zeroizing::new(build_secret_aad(secret_name));

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| StateError::VaultCryptoError)
}

#[derive(Clone, Debug)]
struct EncryptedRecord {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Owner-restricted (`0600` POSIX) encrypted secret vault supporting standalone
/// file persistence or pure in-memory ephemeral storage.
#[derive(Debug)]
pub struct SecretVault {
    path: Option<std::path::PathBuf>,
    state: RwLock<VaultInner>,
}

#[derive(Debug)]
struct VaultInner {
    key: Option<VaultKey>,
    entries: BTreeMap<String, EncryptedRecord>,
}

impl SecretVault {
    /// Opens or creates a file-backed `SecretVault` at `path` (enforcing `0600` POSIX mode)
    /// in an unlocked state using `key`.
    pub fn open_with_key(
        path: impl Into<std::path::PathBuf>,
        key: VaultKey,
    ) -> Result<Self, StateError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        let entries = load_or_init_vault_file(&path)?;
        Ok(Self {
            path: Some(path),
            state: RwLock::new(VaultInner {
                key: Some(key),
                entries,
            }),
        })
    }

    /// Opens an existing (or new empty) file-backed `SecretVault` in a locked state.
    pub fn open_locked(path: impl Into<std::path::PathBuf>) -> Result<Self, StateError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        let entries = load_or_init_vault_file(&path)?;
        Ok(Self {
            path: Some(path),
            state: RwLock::new(VaultInner { key: None, entries }),
        })
    }

    /// Creates a pure in-memory encrypted `SecretVault` (zero disk writes).
    #[must_use]
    pub fn new_in_memory(key: Option<VaultKey>) -> Self {
        Self {
            path: None,
            state: RwLock::new(VaultInner {
                key,
                entries: BTreeMap::new(),
            }),
        }
    }

    /// Locks the vault and zeroizes the in-memory master key.
    pub fn lock(&self) {
        let mut guard = self.state.write();
        guard.key = None;
    }

    /// Unlocks the vault with `key`.
    pub fn unlock(&self, key: VaultKey) {
        let mut guard = self.state.write();
        guard.key = Some(key);
    }

    /// Returns `true` if the vault is currently locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.state.read().key.is_none()
    }

    /// Encrypts and persists `secret` under `key_name`, failing closed with `VaultLocked` if locked.
    pub fn store_secret(&self, key_name: &str, secret: &[u8]) -> Result<(), StateError> {
        let mut guard = self.state.write();
        let Some(master_key) = guard.key.as_ref() else {
            return Err(StateError::VaultLocked);
        };
        let (nonce, ciphertext) = encrypt_secret(master_key, key_name, secret)?;
        let record = EncryptedRecord { nonce, ciphertext };
        if let Some(path) = &self.path {
            // Persist from a candidate copy first so in-memory state never diverges from disk on I/O failure.
            let mut candidate = guard.entries.clone();
            candidate.insert(key_name.to_owned(), record);
            persist_vault_file(path, &candidate)?;
            guard.entries = candidate;
        } else {
            guard.entries.insert(key_name.to_owned(), record);
        }
        Ok(())
    }

    /// Loads and authenticates `key_name`, returning `VaultLocked` if locked or `VaultCryptoError` on tamper.
    pub fn load_secret(&self, key_name: &str) -> Result<Option<Vec<u8>>, StateError> {
        validate_secret_key(key_name)?;
        let guard = self.state.read();
        let Some(master_key) = guard.key.as_ref() else {
            return Err(StateError::VaultLocked);
        };
        let Some(entry) = guard.entries.get(key_name) else {
            return Ok(None);
        };
        let plaintext = decrypt_secret(master_key, key_name, &entry.nonce, &entry.ciphertext)?;
        Ok(Some(plaintext))
    }

    /// Removes `key_name` from the vault (requires unlocked vault).
    pub fn remove_secret(&self, key_name: &str) -> Result<bool, StateError> {
        validate_secret_key(key_name)?;
        let mut guard = self.state.write();
        if guard.key.is_none() {
            return Err(StateError::VaultLocked);
        }
        if !guard.entries.contains_key(key_name) {
            return Ok(false);
        }
        if let Some(path) = &self.path {
            let mut candidate = guard.entries.clone();
            let _ = candidate.remove(key_name);
            persist_vault_file(path, &candidate)?;
            guard.entries = candidate;
        } else {
            let _ = guard.entries.remove(key_name);
        }
        Ok(true)
    }

    /// Lists stored secret names (never values).
    #[must_use]
    pub fn list_keys(&self) -> Vec<String> {
        self.state.read().entries.keys().cloned().collect()
    }
}

struct VaultTempGuard(Option<PathBuf>);

impl VaultTempGuard {
    fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for VaultTempGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn load_or_init_vault_file(path: &Path) -> Result<BTreeMap<String, EncryptedRecord>, StateError> {
    if !path.exists() {
        let empty = BTreeMap::new();
        persist_vault_file(path, &empty)?;
        return Ok(empty);
    }
    restrict_existing_file_0600(path)?;
    let mut file = open_private_file_0600(path, false, false)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).map_err(|err| {
        StateError::DbError(format!(
            "failed to read vault file {}: {err}",
            path.display()
        ))
    })?;
    decode_vault_blob(&data)
}

fn persist_vault_file(
    path: &Path,
    entries: &BTreeMap<String, EncryptedRecord>,
) -> Result<(), StateError> {
    let encoded = encode_vault_blob(entries)?;
    let tmp_path = path.with_extension("vault.tmp");
    let mut tmp_guard = VaultTempGuard(Some(tmp_path.clone()));
    {
        let mut tmp_file = open_private_file_0600(&tmp_path, true, true)?;
        tmp_file.write_all(&encoded).map_err(|err| {
            StateError::CommitFailed(format!("failed to write vault temp file: {err}"))
        })?;
        tmp_file.sync_all().map_err(|err| {
            StateError::CommitFailed(format!("failed to fsync vault temp file: {err}"))
        })?;
    }
    restrict_existing_file_0600(&tmp_path)?;
    std::fs::rename(&tmp_path, path).map_err(|err| {
        StateError::CommitFailed(format!(
            "failed to replace vault file {}: {err}",
            path.display()
        ))
    })?;
    tmp_guard.defuse();
    restrict_existing_file_0600(path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn encode_vault_blob(entries: &BTreeMap<String, EncryptedRecord>) -> Result<Vec<u8>, StateError> {
    let count = u32::try_from(entries.len())
        .map_err(|_| StateError::DbError("too many vault entries".to_owned()))?;
    let mut buf = Vec::new();
    buf.extend_from_slice(VAULT_FILE_MAGIC);
    buf.extend_from_slice(&count.to_be_bytes());
    for (name, rec) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u32::try_from(name_bytes.len())
            .map_err(|_| StateError::DbError("vault key too long".to_owned()))?;
        let nonce_len = u16::try_from(rec.nonce.len()).map_err(|_| StateError::VaultCryptoError)?;
        let ct_len = u32::try_from(rec.ciphertext.len())
            .map_err(|_| StateError::DbError("vault ciphertext too large".to_owned()))?;
        buf.extend_from_slice(&name_len.to_be_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&nonce_len.to_be_bytes());
        buf.extend_from_slice(&rec.nonce);
        buf.extend_from_slice(&ct_len.to_be_bytes());
        buf.extend_from_slice(&rec.ciphertext);
    }
    Ok(buf)
}

fn decode_vault_blob(data: &[u8]) -> Result<BTreeMap<String, EncryptedRecord>, StateError> {
    let magic = data
        .get(..VAULT_FILE_MAGIC.len())
        .ok_or(StateError::VaultCryptoError)?;
    if magic != VAULT_FILE_MAGIC {
        return Err(StateError::VaultCryptoError);
    }
    let mut pos = VAULT_FILE_MAGIC.len();
    let count_bytes: [u8; 4] = data
        .get(pos..pos.saturating_add(4))
        .and_then(|s| s.try_into().ok())
        .ok_or(StateError::VaultCryptoError)?;
    pos = pos.saturating_add(4);
    let count = u32::from_be_bytes(count_bytes) as usize;

    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let name_len_bytes: [u8; 4] = data
            .get(pos..pos.saturating_add(4))
            .and_then(|s| s.try_into().ok())
            .ok_or(StateError::VaultCryptoError)?;
        pos = pos.saturating_add(4);
        let name_len = u32::from_be_bytes(name_len_bytes) as usize;
        let name_slice = data
            .get(pos..pos.saturating_add(name_len))
            .ok_or(StateError::VaultCryptoError)?;
        pos = pos.saturating_add(name_len);
        let name = core::str::from_utf8(name_slice)
            .map_err(|_| StateError::VaultCryptoError)?
            .to_owned();
        validate_secret_key(&name)?;

        let nonce_len_bytes: [u8; 2] = data
            .get(pos..pos.saturating_add(2))
            .and_then(|s| s.try_into().ok())
            .ok_or(StateError::VaultCryptoError)?;
        pos = pos.saturating_add(2);
        let nonce_len = usize::from(u16::from_be_bytes(nonce_len_bytes));
        let nonce = data
            .get(pos..pos.saturating_add(nonce_len))
            .ok_or(StateError::VaultCryptoError)?
            .to_vec();
        pos = pos.saturating_add(nonce_len);

        let ct_len_bytes: [u8; 4] = data
            .get(pos..pos.saturating_add(4))
            .and_then(|s| s.try_into().ok())
            .ok_or(StateError::VaultCryptoError)?;
        pos = pos.saturating_add(4);
        let ct_len = u32::from_be_bytes(ct_len_bytes) as usize;
        let ciphertext = data
            .get(pos..pos.saturating_add(ct_len))
            .ok_or(StateError::VaultCryptoError)?
            .to_vec();
        pos = pos.saturating_add(ct_len);

        entries.insert(name, EncryptedRecord { nonce, ciphertext });
    }
    if pos != data.len() {
        return Err(StateError::VaultCryptoError);
    }
    Ok(entries)
}
