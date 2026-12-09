//! Self-signed ECDSA P-256 and live-reloaded custom PEM X.509 certificate identity +
//! `rustls` server/client configuration for opt-in LAN / overlay HTTPS (`bt-api`).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bt_net::{
    NetError, StrictTlsConfig, build_tls_server_config, build_tls_server_config_with_resolver,
    certified_key_from_der, extract_cert_spki_sha256, validate_explicit_lan_bind_addr,
};
use parking_lot::RwLock;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::ServerConfig;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use crate::error::{ControlError, hex_encode};

/// Maximum PEM file size accepted for custom `--tls-cert` / `--tls-key` (`256 KiB`).
pub const MAX_PEM_FILE_BYTES: usize = 256 * 1024;
/// Maximum X.509 certificate chain depth loaded from a custom PEM file (`16`).
pub const MAX_CERT_CHAIN_LEN: usize = 16;
/// Default periodic metadata check interval for custom PEM certificate reloads (`30 s`).
pub const DEFAULT_TLS_RELOAD_POLL_MS: u64 = 30_000;

#[derive(Clone)]
struct ActiveCertState {
    certified_key: Arc<CertifiedKey>,
    cert_der: Vec<u8>,
    cert_pem: String,
    spki_sha256: [u8; 32],
    spki_sha256_hex: String,
}

/// Thread-safe dynamic `ResolvesServerCert` holding the currently active LAN/overlay TLS keypair.
pub struct ReloadableLanTlsCert {
    state: RwLock<ActiveCertState>,
}

impl std::fmt::Debug for ReloadableLanTlsCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cur = self.state.read();
        f.debug_struct("ReloadableLanTlsCert")
            .field("spki_sha256_hex", &cur.spki_sha256_hex)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ReloadableLanTlsCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.state.read().certified_key))
    }
}

impl ReloadableLanTlsCert {
    fn load_state_from_pem_files(
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<ActiveCertState, ControlError> {
        let cert_pem = read_bounded_pem_file(cert_path, "TLS certificate")?;
        let key_pem = Zeroizing::new(read_bounded_pem_file(key_path, "TLS private key")?);

        let chain = parse_pem_certs(&cert_pem)?;
        let leaf_der = chain
            .first()
            .map(|c| c.as_ref().to_vec())
            .ok_or_else(|| ControlError::BadRequest("TLS certificate PEM is empty".to_owned()))?;
        let key_der = parse_pem_private_key(&key_pem)?;

        let spki_sha256 = extract_cert_spki_sha256(&leaf_der).ok_or_else(|| {
            ControlError::Net(NetError::InvalidEndpoint(
                "certificate missing valid SPKI sequence".to_owned(),
            ))
        })?;
        let spki_sha256_hex = hex_encode(&spki_sha256);
        let certified_key = certified_key_from_der(chain, key_der)?;

        Ok(ActiveCertState {
            certified_key,
            cert_der: leaf_der,
            cert_pem,
            spki_sha256,
            spki_sha256_hex,
        })
    }

    /// Parses and validates `cert_path` and `key_path`, atomically swapping the live
    /// certificate on success and preserving the previous certificate on any error.
    pub fn reload_from_pem_files(
        &self,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<String, ControlError> {
        let next = Self::load_state_from_pem_files(cert_path, key_path)?;
        let spki_hex = next.spki_sha256_hex.clone();
        *self.state.write() = next;
        Ok(spki_hex)
    }

    /// Returns the currently active leaf SPKI SHA-256 hex digest.
    #[must_use]
    pub fn current_spki_sha256_hex(&self) -> String {
        self.state.read().spki_sha256_hex.clone()
    }
}

/// Generated or loaded LAN/overlay HTTPS identity (self-signed ECDSA P-256 or custom PEM).
#[derive(Clone)]
pub struct LanTlsIdentity {
    pub lan_ip: IpAddr,
    pub mdns_hostname: Option<String>,
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    key_der: Zeroizing<Vec<u8>>,
    pub spki_sha256: [u8; 32],
    pub spki_sha256_hex: String,
    pub server_config: Arc<ServerConfig>,
    custom_pem_paths: Option<(PathBuf, PathBuf)>,
    reloader: Option<Arc<ReloadableLanTlsCert>>,
    reload_interval_ms: u64,
}

impl std::fmt::Debug for LanTlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanTlsIdentity")
            .field("lan_ip", &self.lan_ip)
            .field("mdns_hostname", &self.mdns_hostname)
            .field("spki_sha256_hex", &self.current_spki_sha256_hex())
            .field("custom_pem", &self.custom_pem_paths.is_some())
            .finish_non_exhaustive()
    }
}

impl LanTlsIdentity {
    /// Generates a self-signed ECDSA P-256 certificate bound to `lan_ip` (and optional `.local` DNS
    /// SAN), returning both `rustls::ServerConfig` and the SPKI SHA-256 fingerprint.
    ///
    /// Rejects unspecified (`0.0.0.0`, `::`) or multicast bind addresses via
    /// [`validate_explicit_lan_bind_addr`].
    pub fn generate(lan_ip: IpAddr, mdns_hostname: Option<&str>) -> Result<Self, ControlError> {
        validate_explicit_lan_bind_addr(SocketAddr::new(lan_ip, 0), &[])?;

        let mut sans = vec![lan_ip.to_string()];
        let clean_mdns = normalize_mdns_hostname(mdns_hostname)?;
        if let Some(ref host) = clean_mdns {
            sans.push(host.clone());
        }

        let mut params = CertificateParams::new(sans)
            .map_err(|e| ControlError::Internal(format!("cert SAN params error: {e}")))?;
        params.distinguished_name.push(
            DnType::CommonName,
            clean_mdns.as_deref().unwrap_or("bt-remote"),
        );
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ControlError::Internal(format!("ECDSA P-256 keygen failed: {e}")))?;
        let cert = params.self_signed(&key_pair).map_err(|e| {
            ControlError::Internal(format!("self-signed cert generation failed: {e}"))
        })?;

        let cert_der = cert.der().as_ref().to_vec();
        let cert_pem = cert.pem();
        let key_der = Zeroizing::new(key_pair.serialize_der());

        Self::from_der_parts(lan_ip, clean_mdns, cert_der, cert_pem, key_der)
    }

    /// Reconstructs a [`LanTlsIdentity`] from existing DER certificate and PKCS#8 private key bytes.
    pub fn from_der_parts(
        lan_ip: IpAddr,
        mdns_hostname: Option<String>,
        cert_der: Vec<u8>,
        cert_pem: String,
        key_der: Zeroizing<Vec<u8>>,
    ) -> Result<Self, ControlError> {
        validate_explicit_lan_bind_addr(SocketAddr::new(lan_ip, 0), &[])?;
        let spki_sha256 = extract_cert_spki_sha256(&cert_der).ok_or_else(|| {
            ControlError::Net(NetError::InvalidEndpoint(
                "certificate missing valid SPKI sequence".to_owned(),
            ))
        })?;
        let spki_sha256_hex = hex_encode(&spki_sha256);

        let chain = vec![CertificateDer::from(cert_der.clone())];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        let server_config = build_tls_server_config(chain, key)?;

        Ok(Self {
            lan_ip,
            mdns_hostname,
            cert_der,
            cert_pem,
            key_der,
            spki_sha256,
            spki_sha256_hex,
            server_config,
            custom_pem_paths: None,
            reloader: None,
            reload_interval_ms: DEFAULT_TLS_RELOAD_POLL_MS,
        })
    }

    /// Loads an operator-provided PEM certificate chain + private key (`tailscale cert`, Caddy,
    /// certbot, step-ca) backed by a live [`ReloadableLanTlsCert`] resolver.
    pub fn from_pem_files(
        lan_ip: IpAddr,
        mdns_hostname: Option<String>,
        cert_path: PathBuf,
        key_path: PathBuf,
    ) -> Result<Self, ControlError> {
        validate_explicit_lan_bind_addr(SocketAddr::new(lan_ip, 0), &[])?;
        let clean_mdns = normalize_mdns_hostname(mdns_hostname.as_deref())?;
        let initial = ReloadableLanTlsCert::load_state_from_pem_files(&cert_path, &key_path)?;
        let cert_der = initial.cert_der.clone();
        let cert_pem = initial.cert_pem.clone();
        let spki_sha256 = initial.spki_sha256;
        let spki_sha256_hex = initial.spki_sha256_hex.clone();

        let reloader = Arc::new(ReloadableLanTlsCert {
            state: RwLock::new(initial),
        });
        let resolver_dyn: Arc<dyn ResolvesServerCert> =
            Arc::clone(&reloader) as Arc<dyn ResolvesServerCert>;
        let server_config = build_tls_server_config_with_resolver(resolver_dyn)?;

        Ok(Self {
            lan_ip,
            mdns_hostname: clean_mdns,
            cert_der,
            cert_pem,
            key_der: Zeroizing::new(Vec::new()),
            spki_sha256,
            spki_sha256_hex,
            server_config,
            custom_pem_paths: Some((cert_path, key_path)),
            reloader: Some(reloader),
            reload_interval_ms: DEFAULT_TLS_RELOAD_POLL_MS,
        })
    }

    /// Overrides the periodic custom PEM poll interval (clamped to `>= 50 ms`).
    #[must_use]
    pub fn with_reload_interval_ms(mut self, interval_ms: u64) -> Self {
        self.reload_interval_ms = interval_ms.max(50);
        self
    }

    /// Returns custom `(cert_path, key_path)` if backed by external PEM files.
    #[must_use]
    pub fn custom_pem_paths(&self) -> Option<(&Path, &Path)> {
        self.custom_pem_paths
            .as_ref()
            .map(|(c, k)| (c.as_path(), k.as_path()))
    }

    /// Returns the periodic custom PEM poll interval in milliseconds.
    #[must_use]
    pub const fn reload_interval_ms(&self) -> u64 {
        self.reload_interval_ms
    }

    /// Reloads custom PEM files if configured, returning `Ok(Some(new_spki_hex))` on update or
    /// `Ok(None)` when using the built-in self-signed identity.
    pub fn reload_if_custom(&self) -> Result<Option<String>, ControlError> {
        let Some((cert_path, key_path)) = self.custom_pem_paths.as_ref() else {
            return Ok(None);
        };
        let Some(ref reloader) = self.reloader else {
            return Ok(None);
        };
        let spki = reloader.reload_from_pem_files(cert_path, key_path)?;
        Ok(Some(spki))
    }

    /// Returns the live SPKI SHA-256 hex fingerprint (tracking live reloads if custom).
    #[must_use]
    pub fn current_spki_sha256_hex(&self) -> String {
        match self.reloader {
            Some(ref r) => r.current_spki_sha256_hex(),
            None => self.spki_sha256_hex.clone(),
        }
    }

    /// Builds a matching client [`StrictTlsConfig`] pinned exclusively to this server's SPKI SHA-256.
    pub fn client_pinned_tls(&self) -> Result<StrictTlsConfig, ControlError> {
        let cur_spki = match self.reloader {
            Some(ref r) => r.state.read().spki_sha256,
            None => self.spki_sha256,
        };
        Ok(StrictTlsConfig::with_pinned_spki_sha256(cur_spki)?)
    }

    /// Returns PKCS#8 DER private key bytes for persistence (zeroized on drop).
    #[must_use]
    pub fn pkcs8_key_der(&self) -> &[u8] {
        &self.key_der
    }
}

fn normalize_mdns_hostname(mdns_hostname: Option<&str>) -> Result<Option<String>, ControlError> {
    let clean_mdns = mdns_hostname
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(ref host) = clean_mdns
        && !host.ends_with(".local")
    {
        return Err(ControlError::BadRequest(format!(
            "mDNS LAN TLS SAN '{host}' must end with .local"
        )));
    }
    Ok(clean_mdns)
}

fn read_bounded_pem_file(path: &Path, label: &str) -> Result<String, ControlError> {
    let meta = std::fs::metadata(path).map_err(|e| {
        ControlError::BadRequest(format!("failed reading {label} '{}': {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(ControlError::BadRequest(format!(
            "{label} path '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > u64::try_from(MAX_PEM_FILE_BYTES).unwrap_or(u64::MAX) {
        return Err(ControlError::BadRequest(format!(
            "{label} file '{}' exceeds {MAX_PEM_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| {
        ControlError::BadRequest(format!("failed reading {label} '{}': {e}", path.display()))
    })?;
    if bytes.len() > MAX_PEM_FILE_BYTES {
        return Err(ControlError::BadRequest(format!(
            "{label} file '{}' exceeds {MAX_PEM_FILE_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| ControlError::BadRequest(format!("{label} file must be valid UTF-8 PEM")))
}

struct PemBlock {
    label: String,
    der: Zeroizing<Vec<u8>>,
}

fn parse_pem_blocks(pem: &str) -> Result<Vec<PemBlock>, ControlError> {
    let mut blocks = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = Zeroizing::new(String::new());

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            if cur_label.is_some() {
                return Err(ControlError::BadRequest(
                    "malformed PEM: nested BEGIN block".to_owned(),
                ));
            }
            let lbl = label.trim();
            if lbl.is_empty() {
                return Err(ControlError::BadRequest(
                    "malformed PEM: empty block label".to_owned(),
                ));
            }
            cur_label = Some(lbl.to_owned());
            cur_b64.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ")
            && let Some(end_label) = rest.strip_suffix("-----")
        {
            let Some(expected) = cur_label.take() else {
                return Err(ControlError::BadRequest(
                    "malformed PEM: unmatched END block".to_owned(),
                ));
            };
            if expected != end_label.trim() {
                return Err(ControlError::BadRequest(format!(
                    "malformed PEM: END label '{}' did not match BEGIN '{}'",
                    end_label.trim(),
                    expected
                )));
            }
            let der_bytes = BASE64_STANDARD.decode(cur_b64.as_bytes()).map_err(|e| {
                ControlError::BadRequest(format!("invalid PEM base64 payload: {e}"))
            })?;
            cur_b64.clear();
            blocks.push(PemBlock {
                label: expected,
                der: Zeroizing::new(der_bytes),
            });
            continue;
        }
        if cur_label.is_some() && !line.is_empty() {
            if cur_b64.len().saturating_add(line.len()) > MAX_PEM_FILE_BYTES {
                return Err(ControlError::BadRequest(
                    "PEM block exceeds maximum size".to_owned(),
                ));
            }
            cur_b64.push_str(line);
        }
    }

    if cur_label.is_some() {
        return Err(ControlError::BadRequest(
            "malformed PEM: unterminated BEGIN block".to_owned(),
        ));
    }
    Ok(blocks)
}

/// Parses one or more X.509 `CERTIFICATE` blocks from a PEM bundle.
pub fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, ControlError> {
    let blocks = parse_pem_blocks(pem)?;
    let mut certs = Vec::new();
    for blk in blocks {
        if blk.label == "CERTIFICATE" {
            if blk.der.is_empty() {
                return Err(ControlError::BadRequest(
                    "empty CERTIFICATE block in PEM".to_owned(),
                ));
            }
            if certs.len() >= MAX_CERT_CHAIN_LEN {
                return Err(ControlError::BadRequest(format!(
                    "certificate chain exceeds maximum depth {MAX_CERT_CHAIN_LEN}"
                )));
            }
            certs.push(CertificateDer::from(blk.der.to_vec()));
        }
    }
    if certs.is_empty() {
        return Err(ControlError::BadRequest(
            "no CERTIFICATE block found in PEM".to_owned(),
        ));
    }
    Ok(certs)
}

/// Parses a PKCS#8, SEC1 EC, or PKCS#1 RSA private key block from a PEM file.
pub fn parse_pem_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, ControlError> {
    let blocks = parse_pem_blocks(pem)?;
    for blk in blocks {
        if blk.der.is_empty() {
            continue;
        }
        match blk.label.as_str() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    blk.der.to_vec(),
                )));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                    blk.der.to_vec(),
                )));
            }
            "RSA PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                    blk.der.to_vec(),
                )));
            }
            _ => {}
        }
    }
    Err(ControlError::BadRequest(
        "no supported PRIVATE KEY block found in TLS key PEM".to_owned(),
    ))
}
