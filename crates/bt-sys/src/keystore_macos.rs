//! macOS Keychain Services (`Security.framework` + `CoreFoundation.framework`)
//! non-interactive master-KEK backend (`bt-sys::keystore_macos`).

use core::ffi::c_void;
use std::ffi::CString;

use zeroize::Zeroizing;

use crate::keystore::{
    KEYSTORE_ACCOUNT, KEYSTORE_SERVICE, KeystoreBackend, KeystoreError, decode_kek_bytes,
    generate_random_kek,
};

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_SEC_UNLOCK_STATE_STATUS: u32 = 1;

const ERR_SEC_SUCCESS: i32 = 0;
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
const ERR_SEC_INVALID_KEYCHAIN: i32 = -25295;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

#[repr(C)]
struct OpaqueCF(c_void);
type CFAllocatorRef = *const c_void;
type CFStringRef = *const OpaqueCF;
type CFDataRef = *const OpaqueCF;
type CFDictionaryRef = *const OpaqueCF;
type CFTypeRef = *const c_void;
type SecKeychainRef = *mut OpaqueCF;
type CFIndex = isize;
type OSStatus = i32;

// SAFETY: Declares standard CoreFoundation symbols linked from `CoreFoundation.framework`.
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const libc::c_char,
        encoding: u32,
    ) -> CFStringRef;
    fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        num_values: CFIndex,
        key_call_backs: *const c_void,
        value_call_backs: *const c_void,
    ) -> CFDictionaryRef;
    fn CFRelease(cf: CFTypeRef);
}

// SAFETY: Declares standard Security.framework keychain symbols linked from `Security.framework`.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecAttrAccount: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
    static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: CFStringRef;
    static kSecValueData: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecUseAuthenticationUI: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;

    fn SecKeychainCopyDefault(keychain: *mut SecKeychainRef) -> OSStatus;
    fn SecKeychainGetStatus(keychain: SecKeychainRef, keychain_status: *mut u32) -> OSStatus;
    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
}

struct CfGuard(CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CoreFoundation object retained via `Create`/`Copy`.
            unsafe { CFRelease(self.0) };
            self.0 = core::ptr::null();
        }
    }
}

fn cf_string(s: &str) -> Result<CfGuard, KeystoreError> {
    let cstr = CString::new(s)
        .map_err(|_| KeystoreError::InvalidData("Keychain string contains NUL".to_owned()))?;
    // SAFETY: `cstr` is NUL-terminated UTF-8; returns a retained `CFStringRef` managed by `CfGuard`.
    let ref_ptr = unsafe {
        CFStringCreateWithCString(core::ptr::null(), cstr.as_ptr(), K_CF_STRING_ENCODING_UTF8)
    };
    if ref_ptr.is_null() {
        return Err(KeystoreError::OsFailure(
            "CFStringCreateWithCString returned null".to_owned(),
        ));
    }
    Ok(CfGuard(ref_ptr.cast()))
}

fn cf_dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Result<CfGuard, KeystoreError> {
    let keys: Vec<CFTypeRef> = pairs.iter().map(|(k, _)| *k).collect();
    let vals: Vec<CFTypeRef> = pairs.iter().map(|(_, v)| *v).collect();
    let count = CFIndex::try_from(pairs.len())
        .map_err(|_| KeystoreError::InvalidData("CFDictionary size overflow".to_owned()))?;
    // SAFETY: `keys` and `vals` hold `count` valid CoreFoundation object pointers for the call.
    let dict = unsafe {
        CFDictionaryCreate(
            core::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            count,
            &raw const kCFTypeDictionaryKeyCallBacks,
            &raw const kCFTypeDictionaryValueCallBacks,
        )
    };
    if dict.is_null() {
        return Err(KeystoreError::OsFailure(
            "CFDictionaryCreate returned null".to_owned(),
        ));
    }
    Ok(CfGuard(dict.cast()))
}

const fn is_unavailable_status(status: OSStatus) -> bool {
    matches!(
        status,
        ERR_SEC_USER_CANCELED
            | ERR_SEC_NOT_AVAILABLE
            | ERR_SEC_AUTH_FAILED
            | ERR_SEC_NO_SUCH_KEYCHAIN
            | ERR_SEC_INVALID_KEYCHAIN
            | ERR_SEC_INTERACTION_NOT_ALLOWED
            | ERR_SEC_MISSING_ENTITLEMENT
    )
}

fn map_osstatus(status: OSStatus, ctx: &str) -> KeystoreError {
    if is_unavailable_status(status) {
        KeystoreError::Unavailable(format!(
            "{ctx}: macOS Keychain non-interactive access unavailable (OSStatus {status})"
        ))
    } else {
        KeystoreError::OsFailure(format!("{ctx}: macOS Keychain OSStatus {status}"))
    }
}

fn ensure_default_keychain_unlocked() -> Result<(), KeystoreError> {
    let mut kc: SecKeychainRef = core::ptr::null_mut();
    // SAFETY: `kc` is valid stack storage receiving a retained `SecKeychainRef` on success.
    let st = unsafe { SecKeychainCopyDefault(&raw mut kc) };
    if st != ERR_SEC_SUCCESS || kc.is_null() {
        return Err(KeystoreError::Unavailable(format!(
            "no default macOS login keychain (OSStatus {st})"
        )));
    }
    let _kc_guard = CfGuard(kc.cast());

    let mut flags: u32 = 0;
    // SAFETY: `kc` is a valid `SecKeychainRef` and `flags` is writable stack storage.
    let st2 = unsafe { SecKeychainGetStatus(kc, &raw mut flags) };
    if st2 != ERR_SEC_SUCCESS {
        return Err(KeystoreError::Unavailable(format!(
            "default macOS keychain status unavailable (OSStatus {st2})"
        )));
    }
    if (flags & K_SEC_UNLOCK_STATE_STATUS) == 0 {
        return Err(KeystoreError::Unavailable(
            "default macOS login keychain is locked".to_owned(),
        ));
    }
    Ok(())
}

/// Probes non-interactively whether macOS Keychain is unlocked and usable in this session.
pub(crate) fn probe_backend() -> KeystoreBackend {
    if ensure_default_keychain_unlocked().is_err() {
        return KeystoreBackend::Unavailable;
    }
    let Ok(service) = cf_string(KEYSTORE_SERVICE) else {
        return KeystoreBackend::Unavailable;
    };
    let Ok(account) = cf_string(KEYSTORE_ACCOUNT) else {
        return KeystoreBackend::Unavailable;
    };
    // SAFETY: All static `kSec*` symbols are valid Security.framework `CFStringRef` globals.
    let pairs = unsafe {
        [
            (kSecClass.cast(), kSecClassGenericPassword.cast()),
            (kSecAttrService.cast(), service.0),
            (kSecAttrAccount.cast(), account.0),
            (kSecMatchLimit.cast(), kSecMatchLimitOne.cast()),
            (
                kSecUseAuthenticationUI.cast(),
                kSecUseAuthenticationUIFail.cast(),
            ),
        ]
    };
    let Ok(query) = cf_dict(&pairs) else {
        return KeystoreBackend::Unavailable;
    };
    // SAFETY: `query` is a valid `CFDictionaryRef` and `result = NULL` performs existence check.
    let status = unsafe { SecItemCopyMatching(query.0.cast(), core::ptr::null_mut()) };
    if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
        KeystoreBackend::MacOsKeychain
    } else {
        KeystoreBackend::Unavailable
    }
}

fn lookup_kek() -> Result<Option<Zeroizing<[u8; 32]>>, KeystoreError> {
    let service = cf_string(KEYSTORE_SERVICE)?;
    let account = cf_string(KEYSTORE_ACCOUNT)?;
    // SAFETY: All static `kSec*` and `kCFBooleanTrue` globals are valid immutable CF refs.
    let pairs = unsafe {
        [
            (kSecClass.cast(), kSecClassGenericPassword.cast()),
            (kSecAttrService.cast(), service.0),
            (kSecAttrAccount.cast(), account.0),
            (kSecReturnData.cast(), kCFBooleanTrue),
            (kSecMatchLimit.cast(), kSecMatchLimitOne.cast()),
            (
                kSecUseAuthenticationUI.cast(),
                kSecUseAuthenticationUIFail.cast(),
            ),
        ]
    };
    let query = cf_dict(&pairs)?;

    let mut result: CFTypeRef = core::ptr::null();
    // SAFETY: `query` is a valid `CFDictionaryRef` and `result` receives a retained `CFDataRef`.
    let status = unsafe { SecItemCopyMatching(query.0.cast(), &raw mut result) };
    let result_guard = CfGuard(result);

    if status == ERR_SEC_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if status != ERR_SEC_SUCCESS || result_guard.0.is_null() {
        return Err(map_osstatus(status, "SecItemCopyMatching"));
    }

    let data_ref: CFDataRef = result_guard.0.cast();
    // SAFETY: `data_ref` is the `CFDataRef` returned by `SecItemCopyMatching` (`kSecReturnData`).
    let len_raw = unsafe { CFDataGetLength(data_ref) };
    let len = usize::try_from(len_raw)
        .map_err(|_| KeystoreError::InvalidData("negative Keychain CFData length".to_owned()))?;
    if len == 0 {
        return Err(KeystoreError::InvalidData(
            "Keychain KEK item is empty".to_owned(),
        ));
    }
    // SAFETY: `data_ref` is valid for `len` bytes at `CFDataGetBytePtr(data_ref)`.
    let ptr = unsafe { CFDataGetBytePtr(data_ref) };
    if ptr.is_null() {
        return Err(KeystoreError::OsFailure(
            "CFDataGetBytePtr returned null".to_owned(),
        ));
    }
    // SAFETY: `ptr` points to `len` readable bytes owned by `result_guard`.
    let raw = Zeroizing::new(unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec());
    decode_kek_bytes(&raw).map(Some)
}

fn store_new_kek(kek: &[u8; 32]) -> Result<(), KeystoreError> {
    let service = cf_string(KEYSTORE_SERVICE)?;
    let account = cf_string(KEYSTORE_ACCOUNT)?;
    let len_idx = CFIndex::try_from(kek.len())
        .map_err(|_| KeystoreError::InvalidData("KEK length overflow".to_owned()))?;
    // SAFETY: `kek` points to `len_idx` initialized bytes copied into the `CFDataRef`.
    let data_ptr = unsafe { CFDataCreate(core::ptr::null(), kek.as_ptr(), len_idx) };
    if data_ptr.is_null() {
        return Err(KeystoreError::OsFailure(
            "CFDataCreate returned null".to_owned(),
        ));
    }
    let data_guard = CfGuard(data_ptr.cast());

    // SAFETY: All static `kSec*` symbols are valid Security.framework `CFStringRef` globals.
    let pairs_with_accessible = unsafe {
        [
            (kSecClass.cast(), kSecClassGenericPassword.cast()),
            (kSecAttrService.cast(), service.0),
            (kSecAttrAccount.cast(), account.0),
            (kSecValueData.cast(), data_guard.0),
            (
                kSecAttrAccessible.cast(),
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.cast(),
            ),
            (
                kSecUseAuthenticationUI.cast(),
                kSecUseAuthenticationUIFail.cast(),
            ),
        ]
    };
    let attrs = cf_dict(&pairs_with_accessible)?;
    // SAFETY: `attrs` is a valid `CFDictionaryRef` containing all generic-password attributes.
    let mut status = unsafe { SecItemAdd(attrs.0.cast(), core::ptr::null_mut()) };

    // Unentitled CLI binaries on macOS may get `errSecMissingEntitlement` when setting iOS-style
    // `kSecAttrAccessible*` attributes; retry once against the standard unlocked login keychain.
    if status == ERR_SEC_MISSING_ENTITLEMENT {
        // SAFETY: All static `kSec*` symbols are valid Security.framework `CFStringRef` globals.
        let pairs_fallback = unsafe {
            [
                (kSecClass.cast(), kSecClassGenericPassword.cast()),
                (kSecAttrService.cast(), service.0),
                (kSecAttrAccount.cast(), account.0),
                (kSecValueData.cast(), data_guard.0),
                (
                    kSecUseAuthenticationUI.cast(),
                    kSecUseAuthenticationUIFail.cast(),
                ),
            ]
        };
        let attrs_fb = cf_dict(&pairs_fallback)?;
        // SAFETY: `attrs_fb` is a valid `CFDictionaryRef`.
        status = unsafe { SecItemAdd(attrs_fb.0.cast(), core::ptr::null_mut()) };
    }

    if status == ERR_SEC_SUCCESS || status == ERR_SEC_DUPLICATE_ITEM {
        Ok(())
    } else {
        Err(map_osstatus(status, "SecItemAdd"))
    }
}

/// Retrieves the existing 32-byte KEK from macOS Keychain or creates and stores a new one.
pub(crate) fn get_or_create_kek() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    ensure_default_keychain_unlocked()?;
    if let Some(existing) = lookup_kek()? {
        return Ok(existing);
    }
    let kek = generate_random_kek()?;
    store_new_kek(&kek)?;
    // Re-read in case a concurrent caller won an `errSecDuplicateItem` race.
    if let Some(stored) = lookup_kek()? {
        return Ok(stored);
    }
    Ok(kek)
}

/// Retrieves the existing 32-byte KEK from macOS Keychain without creating one.
pub(crate) fn get_existing_kek() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    ensure_default_keychain_unlocked()?;
    match lookup_kek()? {
        Some(kek) => Ok(kek),
        None => Err(KeystoreError::OsFailure(
            "Diskrete master KEK not found in macOS Keychain".to_owned(),
        )),
    }
}
