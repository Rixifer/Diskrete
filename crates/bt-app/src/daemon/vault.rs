use std::net::IpAddr;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{LanTlsIdentity, hex_decode};
use bt_state::{StateStore, VaultKey};
use bt_sys::keystore::{KeystoreError, protect_secret, unprotect_secret};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use super::AppError;

const VAULT_KEYSTORE_LABEL: &str = "diskrete.vault.master.v1";
const VAULT_WRAPPED_FILENAME: &str = "vault.key.wrapped";
const VAULT_PASSPHRASE_WRAPPED_FILENAME: &str = "vault.key.argon2";
const VAULT_UNPROTECTED_FILENAME: &str = "state.vault.unprotected.key";
const LAN_TLS_VAULT_SECRET_KEY: &str = "lan_tls_identity:v1";

pub(super) fn read_nonempty_secret_file_zeroizing(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?,
    );
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(format!(
            "secret file for {label} '{}' was empty",
            path.display()
        ));
    }
    Ok(raw)
}

pub(super) fn read_nonempty_secret_file(path: &Path, label: &str) -> Result<String, String> {
    let mut z = read_nonempty_secret_file_zeroizing(path, label)?;
    Ok(std::mem::take(&mut *z))
}

/// Returns `true` when anything (file, directory, or dangling symlink) occupies `path`.
fn path_entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Writes `bytes` to `path` crash-safely: the blob is written and fsynced to an owner-only
/// sibling temp file and then renamed over `path`, so a crash never leaves a truncated or
/// missing key file behind (the previous version stays intact until the rename).
pub(crate) fn write_owner_only_blob(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    use std::io::Write as _;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        bt_sys::fs::ensure_owner_only_dir(parent)?;
    }
    let Some(file_name) = path.file_name() else {
        return Err(AppError::Vault(format!(
            "secret blob path has no file name: {}",
            path.display()
        )));
    };
    let mut suffix = [0_u8; 8];
    getrandom::fill(&mut suffix)
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    let tmp_path = path.with_file_name(format!(
        ".{}.tmp.{:016x}",
        file_name.to_string_lossy(),
        u64::from_le_bytes(suffix)
    ));
    let written = (|| -> std::io::Result<()> {
        let mut file = bt_sys::fs::create_owner_only_file_0600(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        bt_sys::fs::restrict_owner_only_file_0600(&tmp_path)?;
        std::fs::rename(&tmp_path, path)
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    bt_sys::fs::restrict_owner_only_file_0600(path)?;
    #[cfg(unix)]
    if let Some(parent) = parent
        && let Ok(dir) = std::fs::File::open(parent)
    {
        // Best-effort: make the rename itself durable.
        let _ = dir.sync_all();
    }
    Ok(())
}

fn decode_vault_key_bytes(raw: &[u8]) -> Result<VaultKey, AppError> {
    if raw.len() == 32 {
        let mut buf = Zeroizing::new([0_u8; 32]);
        buf.copy_from_slice(raw);
        return Ok(VaultKey::from_bytes(*buf));
    }
    if let Ok(text) = core::str::from_utf8(raw)
        && let Some(decoded_vec) = hex_decode(text.trim())
    {
        let decoded = Zeroizing::new(decoded_vec);
        if decoded.len() == 32 {
            let mut buf = Zeroizing::new([0_u8; 32]);
            buf.copy_from_slice(&decoded);
            return Ok(VaultKey::from_bytes(*buf));
        }
    }
    Err(AppError::State(bt_state::StateError::VaultCryptoError))
}

fn derive_wrapping_key_argon2id(
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, AppError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0_u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    Ok(out)
}

fn unlock_or_init_passphrase_wrapped_vault(
    data_dir: &Path,
    passphrase: &str,
) -> Result<VaultKey, AppError> {
    const MAGIC: &[u8; 8] = b"DKPWVLT1";
    let wrapped_path = data_dir.join(VAULT_PASSPHRASE_WRAPPED_FILENAME);
    if wrapped_path.exists() {
        bt_sys::fs::restrict_owner_only_file_0600(&wrapped_path)?;
        let blob = std::fs::read(&wrapped_path)?;
        if blob.len() < 8 + 16 + 12 + 32 + 16 || blob.get(..8) != Some(MAGIC.as_slice()) {
            return Err(AppError::State(bt_state::StateError::VaultCryptoError));
        }
        let mut salt = [0_u8; 16];
        let mut nonce_bytes = [0_u8; 12];
        let Some(salt_slice) = blob.get(8..24) else {
            return Err(AppError::State(bt_state::StateError::VaultCryptoError));
        };
        let Some(nonce_slice) = blob.get(24..36) else {
            return Err(AppError::State(bt_state::StateError::VaultCryptoError));
        };
        let Some(ct) = blob.get(36..) else {
            return Err(AppError::State(bt_state::StateError::VaultCryptoError));
        };
        salt.copy_from_slice(salt_slice);
        nonce_bytes.copy_from_slice(nonce_slice);
        let kek = derive_wrapping_key_argon2id(passphrase.as_bytes(), &salt)?;
        let key_arr = Key::from(*kek);
        let cipher = ChaCha20Poly1305::new(&key_arr);
        let nonce_arr = Nonce::from(nonce_bytes);
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce_arr,
                    Payload {
                        msg: ct,
                        aad: b"diskrete.vault.passphrase.v1",
                    },
                )
                .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?,
        );
        return decode_vault_key_bytes(&pt);
    }

    // First use of a passphrase in this data directory. Never mint a fresh master key next to
    // key material of another kind: the existing vault would silently become unreadable.
    for other in [VAULT_WRAPPED_FILENAME, VAULT_UNPROTECTED_FILENAME] {
        if path_entry_exists(&data_dir.join(other)) {
            return Err(AppError::Vault(format!(
                "a vault passphrase was supplied but this data directory already holds a different vault key ('{other}'); refusing to generate a new vault key over it (start without the passphrase source to keep using the existing key)"
            )));
        }
    }

    let master = VaultKey::generate()?;
    let mut salt = [0_u8; 16];
    let mut nonce_bytes = [0_u8; 12];
    getrandom::fill(&mut salt)
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    let kek = derive_wrapping_key_argon2id(passphrase.as_bytes(), &salt)?;
    let key_arr = Key::from(*kek);
    let cipher = ChaCha20Poly1305::new(&key_arr);
    let nonce_arr = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: master.as_bytes(),
                aad: b"diskrete.vault.passphrase.v1",
            },
        )
        .map_err(|_| AppError::State(bt_state::StateError::VaultCryptoError))?;
    let mut out = Vec::with_capacity(36_usize.saturating_add(ct.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    write_owner_only_blob(&wrapped_path, &out)?;
    Ok(master)
}

/// Explicit inputs of vault-key resolution. The process environment is consulted only by
/// [`VaultKeySources::from_env`], so callers (and tests) can inject every source directly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultKeySources {
    /// systemd credentials directory (`CREDENTIALS_DIRECTORY`) holding `diskrete_vault_key`
    /// and/or `diskrete_vault_passphrase`.
    pub credentials_dir: Option<PathBuf>,
    /// File holding the vault passphrase (`--vault-passphrase-file` /
    /// `DISKRETE_VAULT_PASSPHRASE_FILE`).
    pub passphrase_file: Option<PathBuf>,
    /// Explicit opt-in (`DISKRETE_ALLOW_UNPROTECTED_VAULT=1`) to an unprotected keyfile when no
    /// OS keystore is usable.
    pub allow_unprotected: bool,
    /// Treats the OS keystore as unavailable when minting a NEW key (never set from the
    /// environment; lets the keystore-less path be exercised on every platform).
    pub disable_os_keystore: bool,
}

impl VaultKeySources {
    /// Reads the sources from the process environment.
    #[must_use]
    pub fn from_env() -> Self {
        let path_var = |name: &str| {
            std::env::var_os(name)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Self {
            credentials_dir: path_var("CREDENTIALS_DIRECTORY"),
            passphrase_file: path_var("DISKRETE_VAULT_PASSPHRASE_FILE"),
            allow_unprotected: std::env::var("DISKRETE_ALLOW_UNPROTECTED_VAULT").as_deref()
                == Ok("1"),
            disable_os_keystore: false,
        }
    }
}

fn load_or_create_unprotected_vault_key(path: &Path) -> Result<VaultKey, AppError> {
    eprintln!(
        "diskreted WARNING: OS keystore unavailable and DISKRETE_ALLOW_UNPROTECTED_VAULT=1 set; storing unprotected keyfile"
    );
    Ok(VaultKey::load_or_create_keyfile(path)?)
}

/// Resolves or initializes the 256-bit state vault key for `data_dir` from the process
/// environment; see [`resolve_or_init_vault_key_with`].
pub fn resolve_or_init_vault_key(data_dir: &Path) -> Result<VaultKey, AppError> {
    resolve_or_init_vault_key_with(data_dir, &VaultKeySources::from_env())
}

/// Resolves or initializes the 256-bit state vault key for `data_dir` without silent plaintext fallback:
/// systemd `CREDENTIALS_DIRECTORY` -> explicit passphrase file -> existing OS-keystore-wrapped key
/// -> new key wrapped by the OS keystore (`DPAPI`/Keychain/SecretService) -> explicit
/// `DISKRETE_ALLOW_UNPROTECTED_VAULT=1` warning mode -> descriptive error.
///
/// Existing key material always wins and is never replaced: failing to unwrap an existing key is
/// a hard error, and a new key is only ever generated when the data directory holds no vault key
/// of any kind. Only [`KeystoreError::Unavailable`] while wrapping a NEW key falls through to the
/// unprotected opt-in; every other keystore failure is reported.
pub fn resolve_or_init_vault_key_with(
    data_dir: &Path,
    sources: &VaultKeySources,
) -> Result<VaultKey, AppError> {
    bt_sys::fs::ensure_owner_only_dir(data_dir)?;

    if let Some(cred_root) = sources.credentials_dir.as_deref() {
        let raw_key_path = cred_root.join("diskrete_vault_key");
        if raw_key_path.exists() {
            let raw = Zeroizing::new(std::fs::read(&raw_key_path)?);
            return decode_vault_key_bytes(&raw);
        }
        let pass_path = cred_root.join("diskrete_vault_passphrase");
        if pass_path.exists() {
            let pass = read_nonempty_secret_file_zeroizing(
                &pass_path,
                "CREDENTIALS_DIRECTORY/diskrete_vault_passphrase",
            )
            .map_err(AppError::InvalidArgs)?;
            return unlock_or_init_passphrase_wrapped_vault(data_dir, &pass);
        }
    }

    if let Some(pass_file) = sources.passphrase_file.as_deref() {
        let pass = read_nonempty_secret_file_zeroizing(pass_file, "vault passphrase file")
            .map_err(AppError::InvalidArgs)?;
        return unlock_or_init_passphrase_wrapped_vault(data_dir, &pass);
    }

    // An existing OS-keystore-wrapped key is authoritative: any failure to unwrap it is a hard
    // error, never a reason to generate a replacement.
    let wrapped_path = data_dir.join(VAULT_WRAPPED_FILENAME);
    if path_entry_exists(&wrapped_path) {
        bt_sys::fs::restrict_owner_only_file_0600(&wrapped_path)?;
        let wrapped = std::fs::read(&wrapped_path)?;
        let unwrapped = Zeroizing::new(unprotect_secret(VAULT_KEYSTORE_LABEL, &wrapped).map_err(
            |e| AppError::InvalidArgs(format!("failed unwrapping vault master key: {e}")),
        )?);
        return decode_vault_key_bytes(&unwrapped);
    }

    // No OS-keystore-wrapped key exists. Before minting one, make sure the data directory holds
    // no vault key of another kind that a new key would silently orphan.
    if path_entry_exists(&data_dir.join(VAULT_PASSPHRASE_WRAPPED_FILENAME)) {
        return Err(AppError::Vault(format!(
            "the vault key in '{}' is passphrase-wrapped ('{VAULT_PASSPHRASE_WRAPPED_FILENAME}') but no passphrase source was supplied; pass --vault-passphrase-file <path>, DISKRETE_VAULT_PASSPHRASE_FILE, or CREDENTIALS_DIRECTORY/diskrete_vault_passphrase (refusing to generate a new vault key over it)",
            data_dir.display()
        )));
    }
    let unprotected_path = data_dir.join(VAULT_UNPROTECTED_FILENAME);
    if path_entry_exists(&unprotected_path) {
        if sources.allow_unprotected {
            return load_or_create_unprotected_vault_key(&unprotected_path);
        }
        return Err(AppError::Vault(format!(
            "the vault key in '{}' is an unprotected keyfile ('{VAULT_UNPROTECTED_FILENAME}') but DISKRETE_ALLOW_UNPROTECTED_VAULT=1 is not set; refusing to generate a new vault key over it",
            data_dir.display()
        )));
    }

    if !sources.disable_os_keystore {
        let master = VaultKey::generate()?;
        match protect_secret(VAULT_KEYSTORE_LABEL, master.as_bytes()) {
            Ok(protected) => {
                write_owner_only_blob(&wrapped_path, &protected)?;
                return Ok(master);
            }
            // No usable OS keystore on this platform / session (decided by the keystore itself,
            // not by a backend probe): fall through to the explicit opt-in below.
            Err(KeystoreError::Unavailable(_)) => {}
            Err(e) => {
                return Err(AppError::InvalidArgs(format!(
                    "failed protecting vault master key: {e}"
                )));
            }
        }
    }

    if sources.allow_unprotected {
        return load_or_create_unprotected_vault_key(&unprotected_path);
    }

    Err(AppError::InvalidArgs(
        "OS keystore unavailable; supply --vault-passphrase-file <path>, DISKRETE_VAULT_PASSPHRASE_FILE, systemd CREDENTIALS_DIRECTORY (diskrete_vault_key or diskrete_vault_passphrase), or explicit DISKRETE_ALLOW_UNPROTECTED_VAULT=1"
            .to_owned(),
    ))
}

/// Name of the encrypted canary secret proving the vault key matches this state database.
pub const VAULT_CANARY_SECRET_KEY: &str = "vault_canary:v1";
const VAULT_CANARY_PLAINTEXT: &[u8] = b"diskrete.vault.canary.v1";

/// Fails start-up closed when `state` is opened with a wrong or changed vault key.
///
/// A fixed canary is stored encrypted under [`VAULT_CANARY_SECRET_KEY`] the first time a
/// persistent store is initialised and must decrypt on every later start. Migration of stores
/// that predate the canary: if other secrets already exist, at least one of them must decrypt
/// with the current key before the canary is written; an empty vault just gets the canary.
/// Ephemeral stores have no persisted secrets and are skipped, as is a store opened without any
/// vault key (it can neither read nor write secrets).
pub async fn verify_or_init_vault_canary(state: &dyn StateStore) -> Result<(), AppError> {
    const WRONG_KEY_HELP: &str = "the vault key does not match this state database (wrong or changed passphrase / credential, or a replaced key file); restore the original key source. Refusing to start so that existing secrets are neither ignored nor overwritten";
    if state.is_ephemeral() {
        return Ok(());
    }
    match state.load_secret(VAULT_CANARY_SECRET_KEY).await {
        Ok(Some(bytes)) => {
            if bytes.as_slice() == VAULT_CANARY_PLAINTEXT {
                Ok(())
            } else {
                Err(AppError::Vault(format!(
                    "vault canary has unexpected content; {WRONG_KEY_HELP}"
                )))
            }
        }
        Ok(None) => {
            let existing = state.list_secret_keys().await?;
            let mut others = existing
                .iter()
                .filter(|name| name.as_str() != VAULT_CANARY_SECRET_KEY)
                .peekable();
            if others.peek().is_some() {
                let mut any_decrypts = false;
                for name in others {
                    if matches!(state.load_secret(name).await, Ok(Some(_))) {
                        any_decrypts = true;
                        break;
                    }
                }
                if !any_decrypts {
                    return Err(AppError::Vault(format!(
                        "none of the existing vault secrets decrypt; {WRONG_KEY_HELP}"
                    )));
                }
            }
            state
                .store_secret(VAULT_CANARY_SECRET_KEY, VAULT_CANARY_PLAINTEXT)
                .await
                .map_err(|e| AppError::Vault(format!("failed writing vault canary: {e}")))
        }
        Err(bt_state::StateError::VaultLocked) => Ok(()),
        Err(err) => Err(AppError::Vault(format!(
            "vault canary failed to decrypt ({err}); {WRONG_KEY_HELP}"
        ))),
    }
}

#[derive(Serialize, Deserialize)]
struct StoredLanTlsIdentity {
    bind_ip: IpAddr,
    mdns_hostname: Option<String>,
    cert_der_b64: String,
    cert_pem: String,
    key_der_b64: String,
}

impl StoredLanTlsIdentity {
    fn wipe_secrets(&mut self) {
        self.key_der_b64.zeroize();
    }
}

impl Drop for StoredLanTlsIdentity {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

fn normalize_mdns_name(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase)
}

pub(super) async fn load_or_generate_persisted_lan_tls(
    state: &dyn StateStore,
    bind_ip: IpAddr,
    mdns_hostname: Option<&str>,
) -> Result<LanTlsIdentity, AppError> {
    // The persisted identity is what paired remotes pin. It is regenerated only when no identity
    // was ever stored (`Ok(None)`) or when the bind IP / mDNS name legitimately changed. A record
    // that cannot be decrypted or parsed is a hard error: silently replacing it would both hide a
    // wrong vault key and destroy the pinned identity.
    const CORRUPT: &str = "the stored LAN TLS identity ('lan_tls_identity:v1') is corrupt; refusing to silently replace the identity paired remotes have pinned";
    let want_mdns = normalize_mdns_name(mdns_hostname);
    if !state.is_ephemeral() {
        match state.load_secret(LAN_TLS_VAULT_SECRET_KEY).await {
            Ok(None) => {}
            Ok(Some(bytes)) => {
                let raw_bytes = Zeroizing::new(bytes);
                let mut stored = serde_json::from_slice::<StoredLanTlsIdentity>(&raw_bytes)
                    .map_err(|_| AppError::Vault(CORRUPT.to_owned()))?;
                let matches_target = stored.bind_ip == bind_ip
                    && normalize_mdns_name(stored.mdns_hostname.as_deref()) == want_mdns;
                if matches_target {
                    let decoded = (
                        STANDARD.decode(stored.cert_der_b64.trim()),
                        STANDARD.decode(stored.key_der_b64.trim()),
                    );
                    stored.key_der_b64.zeroize();
                    let (Ok(cert_der), Ok(key_der_vec)) = decoded else {
                        return Err(AppError::Vault(CORRUPT.to_owned()));
                    };
                    let key_der = Zeroizing::new(key_der_vec);
                    return LanTlsIdentity::from_der_parts(
                        bind_ip,
                        want_mdns,
                        cert_der,
                        stored.cert_pem.clone(),
                        key_der,
                    )
                    .map_err(|_| AppError::Vault(CORRUPT.to_owned()));
                }
                stored.key_der_b64.zeroize();
            }
            Err(err) => {
                return Err(AppError::Vault(format!(
                    "failed loading the stored LAN TLS identity ('lan_tls_identity:v1'): {err}; refusing to silently replace the identity paired remotes have pinned"
                )));
            }
        }
    }

    let generated = LanTlsIdentity::generate(bind_ip, mdns_hostname)?;
    if !state.is_ephemeral() {
        let mut stored = StoredLanTlsIdentity {
            bind_ip: generated.lan_ip,
            mdns_hostname: generated.mdns_hostname.clone(),
            cert_der_b64: STANDARD.encode(&generated.cert_der),
            cert_pem: generated.cert_pem.clone(),
            key_der_b64: STANDARD.encode(generated.pkcs8_key_der()),
        };
        let serialized = serde_json::to_vec(&stored).map(Zeroizing::new);
        stored.key_der_b64.zeroize();
        let serialized = serialized.map_err(|e| {
            AppError::Vault(format!("failed serializing the LAN TLS identity: {e}"))
        })?;
        state
            .store_secret(LAN_TLS_VAULT_SECRET_KEY, &serialized)
            .await
            .map_err(|e| {
                AppError::Vault(format!(
                    "failed persisting the LAN TLS identity ('lan_tls_identity:v1'): {e}"
                ))
            })?;
    }
    Ok(generated)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        StoredLanTlsIdentity, decode_vault_key_bytes, read_nonempty_secret_file_zeroizing,
    };

    #[test]
    fn vault_secret_helpers_decode_trim_and_zeroize_buffers() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("diskrete-vault-l27-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let pass_file = dir.join("pass.txt");
        std::fs::write(&pass_file, b"my-passphrase\r\n").unwrap_or_else(|e| panic!("write: {e}"));
        let pass = read_nonempty_secret_file_zeroizing(&pass_file, "passphrase")
            .unwrap_or_else(|e| panic!("read passphrase: {e}"));
        assert_eq!(pass.as_str(), "my-passphrase");

        let hex_key = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
        let key = decode_vault_key_bytes(hex_key).unwrap_or_else(|e| panic!("decode hex key: {e}"));
        assert_eq!(key.as_bytes()[0], 0x01);

        let mut stored = StoredLanTlsIdentity {
            bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            mdns_hostname: None,
            cert_der_b64: String::new(),
            cert_pem: String::new(),
            key_der_b64: "aaaa".to_owned(),
        };
        stored.wipe_secrets();
        assert!(stored.key_der_b64.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
