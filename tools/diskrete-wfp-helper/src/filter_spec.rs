//! Deterministic Windows Filtering Platform (WFP) provider, sublayer, and filter
//! specification for Diskrete (`diskrete-wfp-helper::filter_spec`).

use std::io;
use std::path::{Path, PathBuf};

/// Platform-independent 128-bit GUID value convertible to `windows_sys::core::GUID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuidSpec(pub u128);

impl GuidSpec {
    #[cfg(windows)]
    #[must_use]
    pub const fn to_win32_guid(self) -> windows_sys::core::GUID {
        windows_sys::core::GUID::from_u128(self.0)
    }
}

/// Fixed Diskrete WFP provider GUID.
pub const DISKRETE_WFP_PROVIDER_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0001);

/// Fixed Diskrete WFP sublayer GUID (high sublayer weight so Diskrete rules stay deterministic).
pub const DISKRETE_WFP_SUBLAYER_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0002);

/// Sublayer weight placing Diskrete's sublayer above default user rules (`0xFF00`).
pub const DISKRETE_WFP_SUBLAYER_WEIGHT: u16 = 0xFF00;

/// Fixed GUIDs for the 4 persistent block-all filters (one per ALE connect/recv-accept v4/v6 layer).
pub const PERSISTENT_BLOCK_CONNECT_V4_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0101);
pub const PERSISTENT_BLOCK_CONNECT_V6_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0102);
pub const PERSISTENT_BLOCK_RECV_ACCEPT_V4_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0103);
pub const PERSISTENT_BLOCK_RECV_ACCEPT_V6_GUID: GuidSpec =
    GuidSpec(0xD15C_A7E0_7A1B_4E2F_9C31_0000_0000_0104);

/// All persistent filter keys in deterministic order for clean uninstall.
pub const ALL_PERSISTENT_FILTER_GUIDS: [GuidSpec; 4] = [
    PERSISTENT_BLOCK_CONNECT_V4_GUID,
    PERSISTENT_BLOCK_CONNECT_V6_GUID,
    PERSISTENT_BLOCK_RECV_ACCEPT_V4_GUID,
    PERSISTENT_BLOCK_RECV_ACCEPT_V6_GUID,
];

/// Persistent block-all rule weight (lowest priority inside Diskrete's sublayer).
pub const WEIGHT_PERSISTENT_BLOCK: u64 = 10;
/// Dynamic-session loopback (`127.0.0.0/8` & `::1/128`) permit weight (> `WEIGHT_PERSISTENT_BLOCK`).
pub const WEIGHT_DYNAMIC_LOOPBACK_PERMIT: u64 = 100;
/// Dynamic-session VPN interface LUID permit weight (> `WEIGHT_DYNAMIC_LOOPBACK_PERMIT`).
pub const WEIGHT_DYNAMIC_VPN_PERMIT: u64 = 200;

/// WFP ALE layer targeted by a filter specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AleLayer {
    AuthConnectV4,
    AuthConnectV6,
    AuthRecvAcceptV4,
    AuthRecvAcceptV6,
}

impl AleLayer {
    /// All four ALE layers covering outbound connect and inbound recv/accept for IPv4 & IPv6.
    pub const ALL: [Self; 4] = [
        Self::AuthConnectV4,
        Self::AuthConnectV6,
        Self::AuthRecvAcceptV4,
        Self::AuthRecvAcceptV6,
    ];

    /// Returns whether this layer matches IPv6 (`true`) or IPv4 (`false`).
    #[must_use]
    pub const fn is_ipv6(self) -> bool {
        matches!(self, Self::AuthConnectV6 | Self::AuthRecvAcceptV6)
    }
}

/// Filter persistence mode inside BFE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterLifetime {
    /// Stored persistently in BFE across reboots and helper crashes.
    Persistent,
    /// Owned by a `FWPM_SESSION_FLAG_DYNAMIC` session and auto-removed by the kernel on exit/crash.
    DynamicSession,
}

/// Filter verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilterAction {
    Block,
    Permit,
}

/// Additional match condition beyond `FWPM_CONDITION_ALE_APP_ID`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleScope {
    /// Matches all traffic from the scoped `diskreted.exe` App ID.
    AllAppTraffic,
    /// Matches loopback remote addresses (`127.0.0.0/8` on v4, `::1/128` on v6).
    Loopback,
    /// Matches packets bound to the specified Windows interface LUID (`NET_LUID`).
    InterfaceLuid(u64),
}

/// Declarative, testable WFP filter rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WfpFilterRuleSpec {
    pub guid: Option<GuidSpec>,
    pub name: &'static str,
    pub layer: AleLayer,
    pub lifetime: FilterLifetime,
    pub action: FilterAction,
    pub weight: u64,
    pub scope: RuleScope,
}

/// Returns the 4 persistent block-all rules scoped to `diskreted.exe`'s App ID.
#[must_use]
pub fn persistent_block_rules() -> Vec<WfpFilterRuleSpec> {
    vec![
        WfpFilterRuleSpec {
            guid: Some(PERSISTENT_BLOCK_CONNECT_V4_GUID),
            name: "Diskrete Persistent Block Outbound IPv4",
            layer: AleLayer::AuthConnectV4,
            lifetime: FilterLifetime::Persistent,
            action: FilterAction::Block,
            weight: WEIGHT_PERSISTENT_BLOCK,
            scope: RuleScope::AllAppTraffic,
        },
        WfpFilterRuleSpec {
            guid: Some(PERSISTENT_BLOCK_CONNECT_V6_GUID),
            name: "Diskrete Persistent Block Outbound IPv6",
            layer: AleLayer::AuthConnectV6,
            lifetime: FilterLifetime::Persistent,
            action: FilterAction::Block,
            weight: WEIGHT_PERSISTENT_BLOCK,
            scope: RuleScope::AllAppTraffic,
        },
        WfpFilterRuleSpec {
            guid: Some(PERSISTENT_BLOCK_RECV_ACCEPT_V4_GUID),
            name: "Diskrete Persistent Block Inbound IPv4",
            layer: AleLayer::AuthRecvAcceptV4,
            lifetime: FilterLifetime::Persistent,
            action: FilterAction::Block,
            weight: WEIGHT_PERSISTENT_BLOCK,
            scope: RuleScope::AllAppTraffic,
        },
        WfpFilterRuleSpec {
            guid: Some(PERSISTENT_BLOCK_RECV_ACCEPT_V6_GUID),
            name: "Diskrete Persistent Block Inbound IPv6",
            layer: AleLayer::AuthRecvAcceptV6,
            lifetime: FilterLifetime::Persistent,
            action: FilterAction::Block,
            weight: WEIGHT_PERSISTENT_BLOCK,
            scope: RuleScope::AllAppTraffic,
        },
    ]
}

/// Returns dynamic-session permit rules for local loopback (`127.0.0.0/8` & `::1/128`)
/// so local control-plane IPC/health probes continue working cleanly while blocked.
#[must_use]
pub fn dynamic_loopback_permit_rules() -> Vec<WfpFilterRuleSpec> {
    AleLayer::ALL
        .into_iter()
        .map(|layer| WfpFilterRuleSpec {
            guid: None,
            name: match layer {
                AleLayer::AuthConnectV4 => "Diskrete Dynamic Permit Loopback Connect IPv4",
                AleLayer::AuthConnectV6 => "Diskrete Dynamic Permit Loopback Connect IPv6",
                AleLayer::AuthRecvAcceptV4 => "Diskrete Dynamic Permit Loopback Recv IPv4",
                AleLayer::AuthRecvAcceptV6 => "Diskrete Dynamic Permit Loopback Recv IPv6",
            },
            layer,
            lifetime: FilterLifetime::DynamicSession,
            action: FilterAction::Permit,
            weight: WEIGHT_DYNAMIC_LOOPBACK_PERMIT,
            scope: RuleScope::Loopback,
        })
        .collect()
}

/// Returns dynamic-session permit rules scoped to the active VPN interface `luid`.
pub fn dynamic_vpn_permit_rules(luid: u64) -> io::Result<Vec<WfpFilterRuleSpec>> {
    if luid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VPN interface LUID must be non-zero",
        ));
    }
    Ok(AleLayer::ALL
        .into_iter()
        .map(|layer| WfpFilterRuleSpec {
            guid: None,
            name: match layer {
                AleLayer::AuthConnectV4 => "Diskrete Dynamic Permit VPN Connect IPv4",
                AleLayer::AuthConnectV6 => "Diskrete Dynamic Permit VPN Connect IPv6",
                AleLayer::AuthRecvAcceptV4 => "Diskrete Dynamic Permit VPN Recv IPv4",
                AleLayer::AuthRecvAcceptV6 => "Diskrete Dynamic Permit VPN Recv IPv6",
            },
            layer,
            lifetime: FilterLifetime::DynamicSession,
            action: FilterAction::Permit,
            weight: WEIGHT_DYNAMIC_VPN_PERMIT,
            scope: RuleScope::InterfaceLuid(luid),
        })
        .collect())
}

/// Strips Windows `\\?\` verbatim prefixes (`\\?\C:\...` -> `C:\...`) while rejecting
/// `\\?\UNC\...` and `\\server\share` network paths.
pub fn strip_windows_verbatim_prefix(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path must not be empty or contain NUL",
        ));
    }
    if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\unc\"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UNC network paths are rejected for WFP App ID scoping",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        if rest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid empty verbatim path",
            ));
        }
        return Ok(rest.to_owned());
    }
    if trimmed.starts_with(r"\\") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UNC network paths are rejected for WFP App ID scoping",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validates and canonicalizes the target `diskreted.exe` path for `FwpmGetAppIdFromFileName0`.
pub fn canonicalize_app_exe_path(path: &Path) -> io::Result<PathBuf> {
    let raw = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "executable path is not valid UTF-8",
        )
    })?;
    let _ = strip_windows_verbatim_prefix(raw)?;
    let canon = std::fs::canonicalize(path)?;
    let canon_str = canon.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "canonical executable path is not valid UTF-8",
        )
    })?;
    let stripped = strip_windows_verbatim_prefix(canon_str)?;
    Ok(PathBuf::from(stripped))
}

fn normalize_app_id_path_str(raw: &str) -> Option<String> {
    let stripped = strip_windows_verbatim_prefix(raw).ok()?;
    let mut out = String::with_capacity(stripped.len());
    let mut prev_sep = false;
    for ch in stripped.chars() {
        let mapped = if ch == '/' { '\\' } else { ch };
        if mapped == '\\' {
            if !prev_sep {
                out.push('\\');
            }
            prev_sep = true;
        } else {
            prev_sep = false;
            out.push(mapped.to_ascii_lowercase());
        }
    }
    while out.len() > 1 && out.ends_with('\\') {
        if out.len() == 3 && out.as_bytes().get(1) == Some(&b':') {
            break;
        }
        out.pop();
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Returns `true` when a reported WFP helper target path matches `expected`,
/// normalizing Windows verbatim prefixes (`\\?\`), slashes, and ASCII case.
#[must_use]
pub fn paths_match_for_app_id(reported: &str, expected: &Path) -> bool {
    let resolve_str = |p: &Path| -> Option<String> {
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        resolved.to_str().map(str::to_owned)
    };
    if reported.trim().is_empty() {
        return false;
    }
    let Some(rep_raw) = resolve_str(Path::new(reported)) else {
        return false;
    };
    let Some(exp_raw) = resolve_str(expected) else {
        return false;
    };
    match (
        normalize_app_id_path_str(&rep_raw),
        normalize_app_id_path_str(&exp_raw),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::paths_match_for_app_id;

    #[test]
    fn app_id_path_matching_normalizes_verbatim_case_and_slashes_and_rejects_bad_paths() {
        assert!(paths_match_for_app_id(
            r"C:\Program Files\Diskrete\diskreted.exe",
            Path::new(r"C:\Program Files\Diskrete\diskreted.exe"),
        ));
        assert!(paths_match_for_app_id(
            r"\\?\c:/program files//Diskrete/DISKRETED.EXE",
            Path::new(r"C:\Program Files\Diskrete\diskreted.exe"),
        ));
        assert!(!paths_match_for_app_id(
            r"C:\Program Files\Other\other.exe",
            Path::new(r"C:\Program Files\Diskrete\diskreted.exe"),
        ));
        assert!(!paths_match_for_app_id(
            "",
            Path::new(r"C:\Program Files\Diskrete\diskreted.exe"),
        ));
        assert!(!paths_match_for_app_id(
            r"\\?\UNC\server\share\diskreted.exe",
            Path::new(r"C:\Program Files\Diskrete\diskreted.exe"),
        ));
    }
}
