//! OS-keystore secret wrapping helpers (`DPAPI` on Windows, Keychain Services on
//! macOS, and Secret Service D-Bus on Linux, with graceful [`KeystoreBackend::Unavailable`]
//! fallback in headless sessions).
//!
//! All `unsafe` OS FFI (`DPAPI` on Windows and `Security.framework`/`CoreFoundation` on
//! macOS) is strictly isolated inside this module family so downstream crates remain
//! `#![forbid(unsafe_code)]`.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

/// Service identifier used for the Diskrete master wrapping key in macOS Keychain and Linux
/// Secret Service.
pub const KEYSTORE_SERVICE: &str = "org.diskrete.vault";

/// Account identifier used for the Diskrete master wrapping key in macOS Keychain and Linux
/// Secret Service.
pub const KEYSTORE_ACCOUNT: &str = "master-kek-v1";

const ENVELOPE_MAGIC: &[u8; 8] = b"DKOSKSV1";
const NONCE_LEN: usize = 12;
const KEK_LEN: usize = 32;

/// Active OS keystore backend for wrapping local vault master keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeystoreBackend {
    WindowsDpapi,
    MacOsKeychain,
    LinuxSecretService,
    Unavailable,
}

/// Errors returned by OS keystore protect/unprotect operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    /// No interactive/OS keystore backend is available on this host/session.
    Unavailable(String),
    /// Invalid input or corrupted protected blob.
    InvalidData(String),
    /// Underlying OS keystore call failed.
    OsFailure(String),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "OS keystore unavailable: {msg}"),
            Self::InvalidData(msg) => write!(f, "OS keystore invalid data: {msg}"),
            Self::OsFailure(msg) => write!(f, "OS keystore failure: {msg}"),
        }
    }
}

impl std::error::Error for KeystoreError {}

/// Returns the OS keystore backend that [`protect_secret`] / [`unprotect_secret`] can actually
/// use on the current host/session without prompting interactively.
#[must_use]
pub fn active_keystore_backend() -> KeystoreBackend {
    #[cfg(miri)]
    {
        KeystoreBackend::Unavailable
    }
    #[cfg(all(windows, not(miri)))]
    {
        KeystoreBackend::WindowsDpapi
    }
    #[cfg(all(target_os = "macos", not(miri)))]
    {
        crate::keystore_macos::probe_backend()
    }
    #[cfg(all(target_os = "linux", not(miri)))]
    {
        crate::keystore_linux::probe_backend()
    }
    #[cfg(all(
        not(miri),
        not(windows),
        not(target_os = "macos"),
        not(target_os = "linux")
    ))]
    {
        KeystoreBackend::Unavailable
    }
}

/// Wraps `plaintext` with the OS user-scoped keystore bound to domain `label`.
///
/// Never falls back to plaintext output: returns `Err(KeystoreError::Unavailable(..))`
/// when no OS keystore is usable in the current environment.
pub fn protect_secret(label: &str, plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    if label.trim().is_empty() {
        return Err(KeystoreError::InvalidData(
            "keystore label must not be empty".to_owned(),
        ));
    }
    if plaintext.is_empty() {
        return Err(KeystoreError::InvalidData(
            "plaintext secret must not be empty".to_owned(),
        ));
    }
    protect_platform(label, plaintext)
}

/// Unwraps a protected blob produced by [`protect_secret`] with the matching `label`.
pub fn unprotect_secret(label: &str, protected: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    if label.trim().is_empty() {
        return Err(KeystoreError::InvalidData(
            "keystore label must not be empty".to_owned(),
        ));
    }
    if protected.is_empty() {
        return Err(KeystoreError::InvalidData(
            "protected blob must not be empty".to_owned(),
        ));
    }
    unprotect_platform(label, protected)
}

/// Wraps `plaintext` under `kek` using `ChaCha20-Poly1305` with `label` bound as AAD.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn seal_with_kek(
    kek: &[u8; KEK_LEN],
    label: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| KeystoreError::OsFailure(format!("CSPRNG failure: {e}")))?;

    let key = Key::from(*kek);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: label.as_bytes(),
            },
        )
        .map_err(|_| KeystoreError::OsFailure("AEAD seal failed".to_owned()))?;

    let mut out = Vec::with_capacity(
        ENVELOPE_MAGIC
            .len()
            .saturating_add(NONCE_LEN)
            .saturating_add(ciphertext.len()),
    );
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Unwraps a versioned AEAD envelope produced by [`seal_with_kek`] verifying `label` AAD.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn open_with_kek(
    kek: &[u8; KEK_LEN],
    label: &str,
    protected: &[u8],
) -> Result<Vec<u8>, KeystoreError> {
    let min_len = ENVELOPE_MAGIC
        .len()
        .saturating_add(NONCE_LEN)
        .saturating_add(16);
    if protected.len() < min_len {
        return Err(KeystoreError::InvalidData(
            "protected keystore envelope is truncated".to_owned(),
        ));
    }
    if protected.get(..ENVELOPE_MAGIC.len()) != Some(ENVELOPE_MAGIC.as_slice()) {
        return Err(KeystoreError::InvalidData(
            "protected keystore envelope magic mismatch".to_owned(),
        ));
    }
    let nonce_end = ENVELOPE_MAGIC.len().saturating_add(NONCE_LEN);
    let Some(nonce_slice) = protected.get(ENVELOPE_MAGIC.len()..nonce_end) else {
        return Err(KeystoreError::InvalidData("missing AEAD nonce".to_owned()));
    };
    let Some(ciphertext) = protected.get(nonce_end..) else {
        return Err(KeystoreError::InvalidData(
            "missing AEAD ciphertext".to_owned(),
        ));
    };
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(nonce_slice);

    let key = Key::from(*kek);
    let cipher = ChaCha20Poly1305::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: label.as_bytes(),
            },
        )
        .map_err(|_| {
            KeystoreError::OsFailure(
                "AEAD authentication failed while unwrapping secret".to_owned(),
            )
        })
}

/// Generates a random 32-byte KEK in zeroized storage.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn generate_random_kek() -> Result<Zeroizing<[u8; KEK_LEN]>, KeystoreError> {
    let mut kek = Zeroizing::new([0_u8; KEK_LEN]);
    getrandom::fill(&mut *kek)
        .map_err(|e| KeystoreError::OsFailure(format!("CSPRNG failure generating KEK: {e}")))?;
    Ok(kek)
}

/// Encodes a 32-byte KEK as lowercase ASCII hex in zeroized storage (safe for Secret Service
/// providers that store secrets as UTF-8 text).
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn encode_kek_hex(kek: &[u8; KEK_LEN]) -> Zeroizing<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(Vec::with_capacity(KEK_LEN.saturating_mul(2)));
    for &b in kek {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        out.push(*HEX.get(hi).unwrap_or(&b'0'));
        out.push(*HEX.get(lo).unwrap_or(&b'0'));
    }
    out
}

/// Decodes either raw 32-byte or 64-byte ASCII hex KEK material into zeroized `[u8; 32]`.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn decode_kek_bytes(raw: &[u8]) -> Result<Zeroizing<[u8; KEK_LEN]>, KeystoreError> {
    if raw.len() == KEK_LEN {
        let mut out = Zeroizing::new([0_u8; KEK_LEN]);
        out.copy_from_slice(raw);
        return Ok(out);
    }
    if let Ok(s) = core::str::from_utf8(raw) {
        let trimmed = s.trim();
        if trimmed.len() == KEK_LEN.saturating_mul(2) {
            let mut out = Zeroizing::new([0_u8; KEK_LEN]);
            let bytes = trimmed.as_bytes();
            let (chunks, _) = bytes.as_chunks::<2>();
            for (idx, chunk) in chunks.iter().enumerate() {
                let hi_b = chunk[0];
                let lo_b = chunk[1];
                let hi = hex_nibble(hi_b)
                    .ok_or_else(|| KeystoreError::InvalidData("non-hex KEK byte".to_owned()))?;
                let lo = hex_nibble(lo_b)
                    .ok_or_else(|| KeystoreError::InvalidData("non-hex KEK byte".to_owned()))?;
                if let Some(dst) = out.get_mut(idx) {
                    *dst = (hi << 4) | lo;
                }
            }
            return Ok(out);
        }
    }
    Err(KeystoreError::InvalidData(
        "stored OS keystore KEK has invalid length or format".to_owned(),
    ))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[cfg(all(windows, not(miri)))]
fn protect_platform(label: &str, plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    use core::ffi::c_void;
    use core::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    use zeroize::Zeroize as _;

    let data_len = u32::try_from(plaintext.len())
        .map_err(|_| KeystoreError::InvalidData("plaintext exceeds u32 DPAPI limit".to_owned()))?;
    let entropy_len = u32::try_from(label.len())
        .map_err(|_| KeystoreError::InvalidData("label exceeds u32 DPAPI limit".to_owned()))?;

    let mut in_copy = Zeroizing::new(plaintext.to_vec());
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: in_copy.as_mut_ptr(),
    };
    let mut entropy_copy = label.as_bytes().to_vec();
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_len,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: All pointers reference valid stack/heap allocations that outlive `CryptProtectData`.
    // `CRYPTPROTECT_UI_FORBIDDEN` guarantees no modal prompt in headless daemon runs.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &raw mut entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    in_copy.zeroize();
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(KeystoreError::OsFailure(format!(
            "CryptProtectData failed: {err}"
        )));
    }
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        if !out_blob.pbData.is_null() {
            // SAFETY: Non-null `pbData` returned by `CryptProtectData` is freed via `LocalFree`.
            unsafe {
                let _ = LocalFree(out_blob.pbData.cast::<c_void>());
            }
        }
        return Err(KeystoreError::OsFailure(
            "CryptProtectData returned empty buffer".to_owned(),
        ));
    }

    let out_len = usize::try_from(out_blob.cbData)
        .map_err(|_| KeystoreError::OsFailure("DPAPI blob size overflow".to_owned()))?;
    // SAFETY: `CryptProtectData` initialized `out_len` contiguous readable bytes at `out_blob.pbData`.
    let result = unsafe { core::slice::from_raw_parts(out_blob.pbData, out_len) }.to_vec();
    // SAFETY: Free OS buffer allocated by `CryptProtectData`.
    unsafe {
        let _ = LocalFree(out_blob.pbData.cast::<c_void>());
    }
    Ok(result)
}

#[cfg(all(windows, not(miri)))]
fn unprotect_platform(label: &str, protected: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    use core::ffi::c_void;
    use core::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    let data_len = u32::try_from(protected.len())
        .map_err(|_| KeystoreError::InvalidData("protected blob exceeds u32 limit".to_owned()))?;
    let entropy_len = u32::try_from(label.len())
        .map_err(|_| KeystoreError::InvalidData("label exceeds u32 limit".to_owned()))?;

    let mut in_copy = protected.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data_len,
        pbData: in_copy.as_mut_ptr(),
    };
    let mut entropy_copy = label.as_bytes().to_vec();
    let mut entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy_len,
        pbData: entropy_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: Input blobs reference valid buffers for the duration of `CryptUnprotectData`.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &raw mut entropy_blob,
            ptr::null_mut(),
            ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(KeystoreError::OsFailure(format!(
            "CryptUnprotectData failed: {err}"
        )));
    }
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        if !out_blob.pbData.is_null() {
            // SAFETY: Non-null `pbData` returned by `CryptUnprotectData` is freed via `LocalFree`.
            unsafe {
                let _ = LocalFree(out_blob.pbData.cast::<c_void>());
            }
        }
        return Err(KeystoreError::OsFailure(
            "CryptUnprotectData returned empty buffer".to_owned(),
        ));
    }

    let out_len = usize::try_from(out_blob.cbData)
        .map_err(|_| KeystoreError::OsFailure("DPAPI plaintext size overflow".to_owned()))?;
    // SAFETY: `CryptUnprotectData` initialized `out_len` readable/writable bytes at `out_blob.pbData`.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out_blob.pbData, out_len) };
    let result = out_slice.to_vec();
    for byte in out_slice {
        // SAFETY: Zeroize plaintext inside OS-allocated DPAPI buffer prior to `LocalFree`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    // SAFETY: Free OS buffer allocated by `CryptUnprotectData`.
    unsafe {
        let _ = LocalFree(out_blob.pbData.cast::<c_void>());
    }
    Ok(result)
}

#[cfg(all(target_os = "macos", not(miri)))]
fn protect_platform(label: &str, plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let kek = crate::keystore_macos::get_or_create_kek()?;
    seal_with_kek(&kek, label, plaintext)
}

#[cfg(all(target_os = "macos", not(miri)))]
fn unprotect_platform(label: &str, protected: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let kek = crate::keystore_macos::get_existing_kek()?;
    open_with_kek(&kek, label, protected)
}

#[cfg(all(target_os = "linux", not(miri)))]
fn protect_platform(label: &str, plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let kek = crate::keystore_linux::get_or_create_kek()?;
    seal_with_kek(&kek, label, plaintext)
}

#[cfg(all(target_os = "linux", not(miri)))]
fn unprotect_platform(label: &str, protected: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let kek = crate::keystore_linux::get_existing_kek()?;
    open_with_kek(&kek, label, protected)
}

#[cfg(any(miri, not(any(windows, target_os = "macos", target_os = "linux"))))]
fn protect_platform(_label: &str, _plaintext: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    Err(KeystoreError::Unavailable(
        "OS keystore is unavailable in this environment; use systemd credentials or a passphrase file"
            .to_owned(),
    ))
}

#[cfg(any(miri, not(any(windows, target_os = "macos", target_os = "linux"))))]
fn unprotect_platform(_label: &str, _protected: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    Err(KeystoreError::Unavailable(
        "OS keystore is unavailable in this environment; use systemd credentials or a passphrase file"
            .to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_label_or_secret_is_rejected() {
        assert!(matches!(
            protect_secret("", b"abc"),
            Err(KeystoreError::InvalidData(_))
        ));
        assert!(matches!(
            protect_secret("diskrete.vault", b""),
            Err(KeystoreError::InvalidData(_))
        ));
        assert!(matches!(
            unprotect_secret("diskrete.vault", b""),
            Err(KeystoreError::InvalidData(_))
        ));
    }

    #[test]
    fn miri_kek_envelope_round_trip_and_aad_tamper_rejection() {
        let Ok(kek) = generate_random_kek() else {
            panic!("KEK generation must succeed");
        };
        let hex = encode_kek_hex(&kek);
        assert_eq!(hex.len(), 64);
        let Ok(decoded) = decode_kek_bytes(&hex) else {
            panic!("KEK hex decode must succeed");
        };
        assert_eq!(*decoded, *kek);

        let secret = [0x5A_u8; 32];
        let Ok(wrapped) = seal_with_kek(&kek, "diskrete.vault.master.v1", &secret) else {
            panic!("AEAD seal must succeed");
        };
        assert_ne!(wrapped.as_slice(), &secret);
        let Ok(unwrapped) = open_with_kek(&kek, "diskrete.vault.master.v1", &wrapped) else {
            panic!("AEAD open must succeed");
        };
        assert_eq!(unwrapped.as_slice(), &secret);

        // Wrong AAD label or wrong KEK or tampered ciphertext must fail.
        assert!(open_with_kek(&kek, "diskrete.vault.wrong", &wrapped).is_err());
        let wrong_kek = [0x11_u8; 32];
        assert!(open_with_kek(&wrong_kek, "diskrete.vault.master.v1", &wrapped).is_err());
        let mut tampered = wrapped.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(open_with_kek(&kek, "diskrete.vault.master.v1", &tampered).is_err());
        assert!(
            open_with_kek(
                &kek,
                "diskrete.vault.master.v1",
                wrapped.get(..8).unwrap_or(&[])
            )
            .is_err()
        );
    }

    /// Ensures the reported keystore backend matches what `protect_secret` actually supports.
    #[test]
    fn miri_active_backend_matches_real_wrapping_capability() {
        let backend = active_keystore_backend();
        #[cfg(miri)]
        {
            assert_eq!(backend, KeystoreBackend::Unavailable);
            assert!(matches!(
                protect_secret("diskrete.vault.v1", &[0x42_u8; 32]),
                Err(KeystoreError::Unavailable(_))
            ));
            assert!(matches!(
                unprotect_secret("diskrete.vault.v1", &[0x42_u8; 32]),
                Err(KeystoreError::Unavailable(_))
            ));
        }
        #[cfg(all(windows, not(miri)))]
        {
            assert_eq!(backend, KeystoreBackend::WindowsDpapi);
        }
        #[cfg(all(not(windows), not(miri)))]
        {
            if backend == KeystoreBackend::Unavailable {
                assert!(matches!(
                    protect_secret("diskrete.vault.v1", &[0x42_u8; 32]),
                    Err(KeystoreError::Unavailable(_))
                ));
                assert!(matches!(
                    unprotect_secret("diskrete.vault.v1", &[0x42_u8; 32]),
                    Err(KeystoreError::Unavailable(_))
                ));
            }
        }
    }

    #[cfg(all(windows, not(miri)))]
    #[test]
    fn dpapi_protect_unprotect_round_trip_and_tamper_rejection() {
        let key = [0x42_u8; 32];
        let wrapped = protect_secret("diskrete.vault.v1", &key)
            .unwrap_or_else(|e| panic!("DPAPI protect failed: {e}"));
        assert_ne!(wrapped.as_slice(), &key);

        let unwrapped = unprotect_secret("diskrete.vault.v1", &wrapped)
            .unwrap_or_else(|e| panic!("DPAPI unprotect failed: {e}"));
        assert_eq!(unwrapped.as_slice(), &key);

        // Wrong domain entropy label must fail unwrapping.
        assert!(unprotect_secret("diskrete.vault.wrong", &wrapped).is_err());

        // Tampered ciphertext must fail integrity check.
        let mut tampered = wrapped;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(unprotect_secret("diskrete.vault.v1", &tampered).is_err());
    }
}
