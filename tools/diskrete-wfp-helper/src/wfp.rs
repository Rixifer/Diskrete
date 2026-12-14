//! Windows Filtering Platform (WFP) session and filter controller (`diskrete-wfp-helper::wfp`).
//!
//! Persistent block-all filters remain registered with BFE even if this helper crashes or
//! has not started at boot; dynamic-session permits (`FWPM_SESSION_FLAG_DYNAMIC`) for
//! loopback and the active VPN interface LUID are automatically removed by the kernel
//! when the helper terminates.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Snapshot of the current WFP helper state returned over local IPC and CLI `status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WfpStatus {
    pub persistent_block_installed: bool,
    #[serde(default)]
    pub persistent_filters_verified: u8,
    pub dynamic_session_active: bool,
    pub loopback_permit_active: bool,
    pub active_vpn_luid: Option<u64>,
    pub target_exe_path: Option<String>,
    pub detail: String,
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
        FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
        FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0,
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0,
        FwpmFilterDeleteByKey0, FwpmFilterGetByKey0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

    use super::WfpStatus;
    use crate::filter_spec::{
        ALL_PERSISTENT_FILTER_GUIDS, AleLayer, DISKRETE_WFP_PROVIDER_GUID,
        DISKRETE_WFP_SUBLAYER_GUID, DISKRETE_WFP_SUBLAYER_WEIGHT, FilterAction, FilterLifetime,
        RuleScope, WfpFilterRuleSpec, canonicalize_app_exe_path, dynamic_loopback_permit_rules,
        dynamic_vpn_permit_rules, persistent_block_rules,
    };

    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    fn wfp_err(op: &str, code: u32) -> io::Error {
        io::Error::other(format!("{op} failed with WFP status 0x{code:08x}"))
    }

    fn to_wide_nul(s: &str) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WFP string contains interior NUL",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    const fn guid_eq(a: windows_sys::core::GUID, b: windows_sys::core::GUID) -> bool {
        a.data1 == b.data1
            && a.data2 == b.data2
            && a.data3 == b.data3
            && a.data4[0] == b.data4[0]
            && a.data4[1] == b.data4[1]
            && a.data4[2] == b.data4[2]
            && a.data4[3] == b.data4[3]
            && a.data4[4] == b.data4[4]
            && a.data4[5] == b.data4[5]
            && a.data4[6] == b.data4[6]
            && a.data4[7] == b.data4[7]
    }

    const fn layer_guid(layer: AleLayer) -> windows_sys::core::GUID {
        match layer {
            AleLayer::AuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            AleLayer::AuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            AleLayer::AuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            AleLayer::AuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    struct WfpEngineHandle(HANDLE);

    // SAFETY: A BFE engine handle is thread-safe across serialized Win32 WFP calls and closed once.
    unsafe impl Send for WfpEngineHandle {}

    impl WfpEngineHandle {
        fn open(dynamic: bool) -> io::Result<Self> {
            let mut session = FWPM_SESSION0::default();
            let mut name_w = to_wide_nul(if dynamic {
                "Diskrete WFP Dynamic Session"
            } else {
                "Diskrete WFP Persistent Session"
            })?;
            session.displayData.name = name_w.as_mut_ptr();
            if dynamic {
                session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            }
            let mut handle: HANDLE = core::ptr::null_mut();
            // SAFETY: `session` and `name_w` are valid live stack allocations for `FwpmEngineOpen0`.
            let rc = unsafe {
                FwpmEngineOpen0(
                    core::ptr::null(),
                    u32::try_from(RPC_C_AUTHN_DEFAULT).unwrap_or(u32::MAX),
                    core::ptr::null(),
                    &raw const session,
                    &raw mut handle,
                )
            };
            if rc != 0 || handle.is_null() {
                return Err(wfp_err("FwpmEngineOpen0", rc));
            }
            Ok(Self(handle))
        }
    }

    impl Drop for WfpEngineHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened by `FwpmEngineOpen0` and is closed once here.
                unsafe {
                    let _ = FwpmEngineClose0(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct WfpAppId(*mut FWP_BYTE_BLOB);

    impl WfpAppId {
        fn from_exe_path(exe_path: &Path) -> io::Result<(Self, String)> {
            let canon = canonicalize_app_exe_path(exe_path)?;
            let display = canon.to_string_lossy().into_owned();
            let wide = to_wide_nul(&display)?;
            let mut blob: *mut FWP_BYTE_BLOB = core::ptr::null_mut();
            // SAFETY: `wide` is a NUL-terminated UTF-16 path; `blob` is freed via `FwpmFreeMemory0`.
            let rc = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &raw mut blob) };
            if rc != 0 || blob.is_null() {
                return Err(wfp_err("FwpmGetAppIdFromFileName0", rc));
            }
            Ok((Self(blob), display))
        }

        fn as_bytes(&self) -> Option<&[u8]> {
            if self.0.is_null() {
                return None;
            }
            // SAFETY: `self.0` is a valid non-null `FWP_BYTE_BLOB` owned by `self` until Drop.
            let blob = unsafe { &*self.0 };
            let len = usize::try_from(blob.size).ok()?;
            if len == 0 || blob.data.is_null() {
                return None;
            }
            // SAFETY: `blob.data` points to `len` initialized bytes owned by `self`.
            Some(unsafe { core::slice::from_raw_parts(blob.data, len) })
        }
    }

    impl Drop for WfpAppId {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let mut raw: *mut c_void = self.0.cast();
                // SAFETY: `self.0` was allocated by `FwpmGetAppIdFromFileName0`.
                unsafe { FwpmFreeMemory0(&raw mut raw) };
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct WfpTransaction<'a> {
        engine: &'a WfpEngineHandle,
        committed: bool,
    }

    impl<'a> WfpTransaction<'a> {
        fn begin(engine: &'a WfpEngineHandle) -> io::Result<Self> {
            // SAFETY: `engine.0` is an open BFE engine handle.
            let rc = unsafe { FwpmTransactionBegin0(engine.0, 0) };
            if rc != 0 {
                return Err(wfp_err("FwpmTransactionBegin0", rc));
            }
            Ok(Self {
                engine,
                committed: false,
            })
        }

        fn commit(mut self) -> io::Result<()> {
            // SAFETY: `self.engine.0` has an active WFP transaction started by `FwpmTransactionBegin0`.
            let rc = unsafe { FwpmTransactionCommit0(self.engine.0) };
            if rc != 0 {
                return Err(wfp_err("FwpmTransactionCommit0", rc));
            }
            self.committed = true;
            Ok(())
        }
    }

    impl Drop for WfpTransaction<'_> {
        fn drop(&mut self) {
            if !self.committed {
                // SAFETY: Roll back any uncommitted transaction cleanly.
                unsafe {
                    let _ = FwpmTransactionAbort0(self.engine.0);
                }
            }
        }
    }

    fn add_filter_spec(
        engine: &WfpEngineHandle,
        app_id: &WfpAppId,
        spec: &WfpFilterRuleSpec,
    ) -> io::Result<u64> {
        let mut name_w = to_wide_nul(spec.name)?;
        let provider_key = DISKRETE_WFP_PROVIDER_GUID.to_win32_guid();

        let mut v4_mask = FWP_V4_ADDR_AND_MASK {
            addr: 0x7F00_0000, // 127.0.0.0 in host byte order
            mask: 0xFF00_0000, // /8 mask
        };
        let mut v6_mask = FWP_V6_ADDR_AND_MASK {
            addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], // ::1
            prefixLength: 128,
        };
        let mut luid_storage: u64 = match spec.scope {
            RuleScope::InterfaceLuid(luid) => luid,
            _ => 0,
        };

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(2);
        let app_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_id.0,
                },
            },
        };
        conditions.push(app_cond);

        match spec.scope {
            RuleScope::AllAppTraffic => {}
            RuleScope::Loopback => {
                let condition_value = if spec.layer.is_ipv6() {
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &raw mut v6_mask,
                        },
                    }
                } else {
                    FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &raw mut v4_mask,
                        },
                    }
                };
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: condition_value,
                });
            }
            RuleScope::InterfaceLuid(_) => {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            uint64: &raw mut luid_storage,
                        },
                    },
                });
            }
        }

        let mut weight_u64: u64 = spec.weight;
        let mut filter = FWPM_FILTER0::default();
        if let Some(g) = spec.guid {
            filter.filterKey = g.to_win32_guid();
        }
        filter.displayData.name = name_w.as_mut_ptr();
        filter.flags = match spec.lifetime {
            FilterLifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT,
            FilterLifetime::DynamicSession => 0,
        };
        filter.providerKey = &raw const provider_key as *mut _;
        filter.layerKey = layer_guid(spec.layer);
        filter.subLayerKey = DISKRETE_WFP_SUBLAYER_GUID.to_win32_guid();
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &raw mut weight_u64,
            },
        };
        filter.numFilterConditions = u32::try_from(conditions.len()).unwrap_or(1);
        filter.filterCondition = conditions.as_mut_ptr();
        filter.action.r#type = match spec.action {
            FilterAction::Block => FWP_ACTION_BLOCK,
            FilterAction::Permit => FWP_ACTION_PERMIT,
        };

        let mut filter_id: u64 = 0;
        // SAFETY: `filter`, `name_w`, `conditions`, `app_id`, and stack condition targets are
        // valid and live for the entire `FwpmFilterAdd0` call.
        let rc = unsafe {
            FwpmFilterAdd0(
                engine.0,
                &raw const filter,
                core::ptr::null_mut(),
                &raw mut filter_id,
            )
        };
        if rc == 0 {
            Ok(filter_id)
        } else if rc == FWP_E_ALREADY_EXISTS && spec.guid.is_some() {
            Ok(0)
        } else {
            Err(wfp_err("FwpmFilterAdd0", rc))
        }
    }

    pub(super) fn install_persistent_block_impl(exe_path: &Path) -> io::Result<String> {
        let (app_id, display_path) = WfpAppId::from_exe_path(exe_path)?;
        let engine = WfpEngineHandle::open(false)?;
        let tx = WfpTransaction::begin(&engine)?;

        let mut prov_name = to_wide_nul("Diskrete WFP Kill-Switch Provider")?;
        let provider = FWPM_PROVIDER0 {
            providerKey: DISKRETE_WFP_PROVIDER_GUID.to_win32_guid(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: prov_name.as_mut_ptr(),
                description: core::ptr::null_mut(),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        // SAFETY: `provider` and `prov_name` are valid stack allocations for `FwpmProviderAdd0`.
        let prov_rc =
            unsafe { FwpmProviderAdd0(engine.0, &raw const provider, core::ptr::null_mut()) };
        if prov_rc != 0 && prov_rc != FWP_E_ALREADY_EXISTS {
            return Err(wfp_err("FwpmProviderAdd0", prov_rc));
        }

        let mut sub_name = to_wide_nul("Diskrete WFP Kill-Switch Sublayer")?;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: DISKRETE_WFP_SUBLAYER_GUID.to_win32_guid(),
            displayData: FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: core::ptr::null_mut(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &raw const provider.providerKey as *mut _,
            weight: DISKRETE_WFP_SUBLAYER_WEIGHT,
            ..Default::default()
        };
        // SAFETY: `sublayer` and `sub_name` are valid stack allocations for `FwpmSubLayerAdd0`.
        let sub_rc =
            unsafe { FwpmSubLayerAdd0(engine.0, &raw const sublayer, core::ptr::null_mut()) };
        if sub_rc != 0 && sub_rc != FWP_E_ALREADY_EXISTS {
            return Err(wfp_err("FwpmSubLayerAdd0", sub_rc));
        }

        // Replace any previously registered persistent block filters atomically so re-running
        // `install --exe <new_path>` updates the App-ID condition instead of leaving stale rules.
        for guid in ALL_PERSISTENT_FILTER_GUIDS {
            let win_guid = guid.to_win32_guid();
            // SAFETY: `win_guid` is a valid stack GUID for `FwpmFilterDeleteByKey0`.
            let rc = unsafe { FwpmFilterDeleteByKey0(engine.0, &raw const win_guid) };
            if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND {
                return Err(wfp_err("FwpmFilterDeleteByKey0", rc));
            }
        }

        for spec in persistent_block_rules() {
            let _ = add_filter_spec(&engine, &app_id, &spec)?;
        }

        tx.commit()?;
        Ok(display_path)
    }

    struct OwnedWfpFilter(*mut FWPM_FILTER0);

    impl Drop for OwnedWfpFilter {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let mut raw: *mut c_void = self.0.cast();
                // SAFETY: `self.0` was allocated by `FwpmFilterGetByKey0` and is freed once here.
                unsafe {
                    FwpmFreeMemory0(&raw mut raw);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    fn audit_persistent_filters_in_bfe(engine: &WfpEngineHandle, expected_app_id: &WfpAppId) -> u8 {
        let Some(expected_bytes) = expected_app_id.as_bytes() else {
            return 0;
        };
        let expected_sublayer = DISKRETE_WFP_SUBLAYER_GUID.to_win32_guid();
        let mut verified = 0_u8;
        for spec in persistent_block_rules() {
            let Some(guid) = spec.guid else {
                continue;
            };
            let win_guid = guid.to_win32_guid();
            let mut filter_ptr: *mut FWPM_FILTER0 = core::ptr::null_mut();
            // SAFETY: `engine.0` is an open BFE handle and `win_guid` is valid stack storage.
            let rc =
                unsafe { FwpmFilterGetByKey0(engine.0, &raw const win_guid, &raw mut filter_ptr) };
            let filter = OwnedWfpFilter(filter_ptr);
            if rc != 0 || filter.0.is_null() {
                continue;
            }
            // SAFETY: `filter.0` is non-null, initialized by `FwpmFilterGetByKey0`, and valid for `filter`.
            let f = unsafe { &*filter.0 };
            if f.action.r#type != FWP_ACTION_BLOCK
                || !guid_eq(f.layerKey, layer_guid(spec.layer))
                || !guid_eq(f.subLayerKey, expected_sublayer)
                || (f.flags & FWPM_FILTER_FLAG_PERSISTENT) == 0
                || f.numFilterConditions != 1
                || f.filterCondition.is_null()
            {
                continue;
            }
            // SAFETY: `f.numFilterConditions == 1` and `f.filterCondition` is non-null.
            let cond = unsafe { &*f.filterCondition };
            if !guid_eq(cond.fieldKey, FWPM_CONDITION_ALE_APP_ID)
                || cond.matchType != FWP_MATCH_EQUAL
                || cond.conditionValue.r#type != FWP_BYTE_BLOB_TYPE
            {
                continue;
            }
            // SAFETY: `cond.conditionValue.r#type == FWP_BYTE_BLOB_TYPE` selects the `byteBlob` field.
            let app_blob_ptr = unsafe { cond.conditionValue.Anonymous.byteBlob };
            if app_blob_ptr.is_null() {
                continue;
            }
            // SAFETY: `app_blob_ptr` is non-null and owned by `filter.0`.
            let app_blob = unsafe { &*app_blob_ptr };
            let Ok(blob_len) = usize::try_from(app_blob.size) else {
                continue;
            };
            if blob_len == 0 || app_blob.data.is_null() {
                continue;
            }
            // SAFETY: `app_blob.data` points to `blob_len` valid bytes owned by `filter.0`.
            let actual_bytes = unsafe { core::slice::from_raw_parts(app_blob.data, blob_len) };
            if actual_bytes == expected_bytes {
                verified = verified.saturating_add(1);
            }
        }
        verified
    }

    pub(super) fn uninstall_persistent_block_impl() -> io::Result<()> {
        let engine = WfpEngineHandle::open(false)?;
        let tx = WfpTransaction::begin(&engine)?;

        for guid in ALL_PERSISTENT_FILTER_GUIDS {
            let win_guid = guid.to_win32_guid();
            // SAFETY: `win_guid` is a valid stack GUID for `FwpmFilterDeleteByKey0`.
            let rc = unsafe { FwpmFilterDeleteByKey0(engine.0, &raw const win_guid) };
            if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND {
                return Err(wfp_err("FwpmFilterDeleteByKey0", rc));
            }
        }

        let sub_guid = DISKRETE_WFP_SUBLAYER_GUID.to_win32_guid();
        // SAFETY: `sub_guid` is a valid stack GUID for `FwpmSubLayerDeleteByKey0`.
        let sub_rc = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &raw const sub_guid) };
        if sub_rc != 0 && sub_rc != FWP_E_SUBLAYER_NOT_FOUND {
            return Err(wfp_err("FwpmSubLayerDeleteByKey0", sub_rc));
        }

        let prov_guid = DISKRETE_WFP_PROVIDER_GUID.to_win32_guid();
        // SAFETY: `prov_guid` is a valid stack GUID for `FwpmProviderDeleteByKey0`.
        let prov_rc = unsafe { FwpmProviderDeleteByKey0(engine.0, &raw const prov_guid) };
        if prov_rc != 0 && prov_rc != FWP_E_PROVIDER_NOT_FOUND {
            return Err(wfp_err("FwpmProviderDeleteByKey0", prov_rc));
        }

        tx.commit()
    }

    pub(super) struct WinDynamicController {
        engine: WfpEngineHandle,
        app_id: WfpAppId,
        target_exe_path: String,
        loopback_ids: Vec<u64>,
        vpn_ids: Vec<u64>,
        active_vpn_luid: Option<u64>,
        persistent_installed: bool,
    }

    impl WinDynamicController {
        pub(super) fn start(exe_path: &Path, install_persistent: bool) -> io::Result<Self> {
            let display_path = if install_persistent {
                install_persistent_block_impl(exe_path)?
            } else {
                canonicalize_app_exe_path(exe_path)?
                    .to_string_lossy()
                    .into_owned()
            };
            let (app_id, _) = WfpAppId::from_exe_path(exe_path)?;
            let engine = WfpEngineHandle::open(true)?;
            let tx = WfpTransaction::begin(&engine)?;
            let mut loopback_ids = Vec::with_capacity(4);
            for spec in dynamic_loopback_permit_rules() {
                loopback_ids.push(add_filter_spec(&engine, &app_id, &spec)?);
            }
            tx.commit()?;

            Ok(Self {
                engine,
                app_id,
                target_exe_path: display_path,
                loopback_ids,
                vpn_ids: Vec::new(),
                active_vpn_luid: None,
                persistent_installed: install_persistent,
            })
        }

        pub(super) fn set_vpn_luid(&mut self, luid: u64) -> io::Result<()> {
            let specs = dynamic_vpn_permit_rules(luid)?;
            let tx = WfpTransaction::begin(&self.engine)?;
            for &id in &self.vpn_ids {
                // SAFETY: `self.engine.0` is open and `id` was returned by `FwpmFilterAdd0`.
                let rc = unsafe { FwpmFilterDeleteById0(self.engine.0, id) };
                if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND {
                    return Err(wfp_err("FwpmFilterDeleteById0", rc));
                }
            }
            let mut new_ids = Vec::with_capacity(specs.len());
            for spec in specs {
                new_ids.push(add_filter_spec(&self.engine, &self.app_id, &spec)?);
            }
            tx.commit()?;
            self.vpn_ids = new_ids;
            self.active_vpn_luid = Some(luid);
            Ok(())
        }

        pub(super) fn clear_permit(&mut self) -> io::Result<()> {
            if self.vpn_ids.is_empty() {
                self.active_vpn_luid = None;
                return Ok(());
            }
            let tx = WfpTransaction::begin(&self.engine)?;
            for &id in &self.vpn_ids {
                // SAFETY: `self.engine.0` is open and `id` was returned by `FwpmFilterAdd0`.
                let rc = unsafe { FwpmFilterDeleteById0(self.engine.0, id) };
                if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND {
                    return Err(wfp_err("FwpmFilterDeleteById0", rc));
                }
            }
            tx.commit()?;
            self.vpn_ids.clear();
            self.active_vpn_luid = None;
            Ok(())
        }

        pub(super) fn uninstall_persistent(&mut self) -> io::Result<()> {
            let engine = &self.engine;
            super::uninstall_persistent_with(
                &mut self.vpn_ids,
                &mut self.loopback_ids,
                &mut self.active_vpn_luid,
                &mut self.persistent_installed,
                |ids| {
                    let tx = WfpTransaction::begin(engine)?;
                    for &id in ids {
                        // SAFETY: `engine.0` is open and `id` was returned by `FwpmFilterAdd0`.
                        let rc = unsafe { FwpmFilterDeleteById0(engine.0, id) };
                        if rc != 0 && rc != FWP_E_FILTER_NOT_FOUND {
                            return Err(wfp_err("FwpmFilterDeleteById0", rc));
                        }
                    }
                    tx.commit()
                },
                uninstall_persistent_block_impl,
            )
        }

        pub(super) fn status(&self) -> WfpStatus {
            let verified = audit_persistent_filters_in_bfe(&self.engine, &self.app_id);
            let detail = if verified == 4 {
                "WFP dynamic session active; 4/4 persistent block filters verified in BFE"
                    .to_owned()
            } else if self.persistent_installed {
                format!("WFP persistent block degraded: only {verified}/4 filters present in BFE")
            } else {
                format!(
                    "WFP dynamic session active without persistent block ({verified}/4 persistent filters in BFE)"
                )
            };
            WfpStatus {
                persistent_block_installed: verified == 4,
                persistent_filters_verified: verified,
                dynamic_session_active: true,
                loopback_permit_active: !self.loopback_ids.is_empty(),
                active_vpn_luid: self.active_vpn_luid,
                target_exe_path: Some(self.target_exe_path.clone()),
                detail,
            }
        }
    }
}

fn uninstall_persistent_with<D, U>(
    vpn_ids: &mut Vec<u64>,
    loopback_ids: &mut Vec<u64>,
    active_vpn_luid: &mut Option<u64>,
    persistent_installed: &mut bool,
    mut delete_dynamic_ids: D,
    mut uninstall_persistent_objects: U,
) -> io::Result<()>
where
    D: FnMut(&[u64]) -> io::Result<()>,
    U: FnMut() -> io::Result<()>,
{
    let mut ids_to_delete = Vec::with_capacity(vpn_ids.len().saturating_add(loopback_ids.len()));
    ids_to_delete.extend_from_slice(vpn_ids);
    ids_to_delete.extend_from_slice(loopback_ids);
    if !ids_to_delete.is_empty() {
        delete_dynamic_ids(&ids_to_delete)?;
        vpn_ids.clear();
        loopback_ids.clear();
    }
    *active_vpn_luid = None;
    uninstall_persistent_objects()?;
    *persistent_installed = false;
    Ok(())
}

#[doc(hidden)]
pub fn uninstall_persistent_with_for_tests<D, U>(
    vpn_ids: &mut Vec<u64>,
    loopback_ids: &mut Vec<u64>,
    active_vpn_luid: &mut Option<u64>,
    persistent_installed: &mut bool,
    delete_dynamic_ids: D,
    uninstall_persistent_objects: U,
) -> io::Result<()>
where
    D: FnMut(&[u64]) -> io::Result<()>,
    U: FnMut() -> io::Result<()>,
{
    uninstall_persistent_with(
        vpn_ids,
        loopback_ids,
        active_vpn_luid,
        persistent_installed,
        delete_dynamic_ids,
        uninstall_persistent_objects,
    )
}

/// Installs persistent App-ID-scoped block-all WFP filters for `exe_path`.
pub fn install_persistent_block(exe_path: &Path) -> io::Result<String> {
    #[cfg(windows)]
    {
        platform::install_persistent_block_impl(exe_path)
    }
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform is only available on Windows",
        ))
    }
}

/// Removes Diskrete's persistent WFP filters, sublayer, and provider from BFE.
pub fn uninstall_persistent_block() -> io::Result<()> {
    #[cfg(windows)]
    {
        platform::uninstall_persistent_block_impl()
    }
    #[cfg(not(windows))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform is only available on Windows",
        ))
    }
}

/// Stateful WFP helper controller owning the dynamic BFE session.
pub struct WfpController {
    #[cfg(windows)]
    inner: platform::WinDynamicController,
    #[cfg(not(windows))]
    _unsupported: (),
}

impl WfpController {
    /// Opens the dynamic WFP session, optionally installing persistent block-all rules first.
    pub fn start(exe_path: &Path, install_persistent: bool) -> io::Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self {
                inner: platform::WinDynamicController::start(exe_path, install_persistent)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (exe_path, install_persistent);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows Filtering Platform is only available on Windows",
            ))
        }
    }

    /// Updates dynamic permit filters to allow traffic on VPN interface `luid`.
    pub fn set_vpn_luid(&mut self, luid: u64) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.set_vpn_luid(luid)
        }
        #[cfg(not(windows))]
        {
            let _ = luid;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows Filtering Platform is only available on Windows",
            ))
        }
    }

    /// Removes all dynamic VPN interface permit filters while keeping persistent block-all active.
    pub fn clear_permit(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.clear_permit()
        }
        #[cfg(not(windows))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows Filtering Platform is only available on Windows",
            ))
        }
    }

    /// Removes dynamic VPN permits and uninstalls persistent block filters, sublayer, and provider.
    pub fn uninstall_persistent_block(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.uninstall_persistent()
        }
        #[cfg(not(windows))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows Filtering Platform is only available on Windows",
            ))
        }
    }

    /// Returns the current [`WfpStatus`] snapshot.
    #[must_use]
    pub fn status(&self) -> WfpStatus {
        #[cfg(windows)]
        {
            self.inner.status()
        }
        #[cfg(not(windows))]
        {
            WfpStatus {
                persistent_block_installed: false,
                persistent_filters_verified: 0,
                dynamic_session_active: false,
                loopback_permit_active: false,
                active_vpn_luid: None,
                target_exe_path: None,
                detail: "WFP unsupported on non-Windows host".to_owned(),
            }
        }
    }
}
