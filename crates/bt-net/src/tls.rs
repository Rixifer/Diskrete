//! Strict `rustls` TLS stream adapter over any compartment [`TransportStream`].
//!
//! Enforces strict X.509 certificate chain and SNI/IP SAN validation using
//! `rustls` + `ring` (audited C/ASM + Rust cryptography, permissive SPDX). Zero
//! `verify_none` or certificate-validation bypass hooks exist anywhere.

use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bt_sim::BoxFuture;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError,
    RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
};
use sha2::{Digest, Sha256};
use webpki::EndEntityCert;

use crate::{NetError, TransportStream};

/// Strict TLS client verification configuration (never allows `verify_none`).
#[derive(Clone)]
pub struct StrictTlsConfig {
    client_config: Arc<ClientConfig>,
}

impl std::fmt::Debug for StrictTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrictTlsConfig").finish_non_exhaustive()
    }
}

impl StrictTlsConfig {
    /// Builds a strict TLS configuration using the OS native certificate store.
    pub fn system_roots() -> Result<Self, NetError> {
        static CACHED_SYSTEM_ROOTS: std::sync::OnceLock<StrictTlsConfig> =
            std::sync::OnceLock::new();
        if let Some(cached) = CACHED_SYSTEM_ROOTS.get() {
            return Ok(cached.clone());
        }
        let cert_result = rustls_native_certs::load_native_certs();
        let mut roots = RootCertStore::empty();
        for cert in cert_result.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() && !cert_result.errors.is_empty() {
            return Err(NetError::PolicyRejected(format!(
                "failed to load OS root certificates: {:?}",
                cert_result.errors
            )));
        }
        let cfg = Self::with_root_store(roots)?;
        let _ = CACHED_SYSTEM_ROOTS.set(cfg.clone());
        Ok(cfg)
    }

    /// Builds a strict TLS configuration pinned to an explicit [`RootCertStore`].
    pub fn with_root_store(roots: RootCertStore) -> Result<Self, NetError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::PolicyRejected(format!("TLS version config failed: {e}")))?;
        let mut config = builder.with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            client_config: Arc::new(config),
        })
    }

    /// Builds a strict TLS configuration trusting only the supplied DER CA certificates.
    pub fn with_custom_roots<'a>(
        certs: impl IntoIterator<Item = CertificateDer<'a>>,
    ) -> Result<Self, NetError> {
        let mut roots = RootCertStore::empty();
        for cert in certs {
            roots
                .add(cert.into_owned())
                .map_err(|e| NetError::PolicyRejected(format!("invalid root certificate: {e}")))?;
        }
        Self::with_root_store(roots)
    }

    /// Builds a strict TLS configuration pinned to an exact SHA-256 SubjectPublicKeyInfo
    /// fingerprint while still enforcing X.509 validity window and SAN matching.
    pub fn with_pinned_spki_sha256(expected_spki_sha256: [u8; 32]) -> Result<Self, NetError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(PinnedSpkiServerCertVerifier {
            expected_spki_sha256,
            provider: Arc::clone(&provider),
        });
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::PolicyRejected(format!("TLS version config failed: {e}")))?;
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            client_config: Arc::new(config),
        })
    }

    /// Returns a clone of this TLS configuration with ALPN set to `"dot"` (RFC 7858)
    /// for DNS-over-TLS connections.
    #[must_use]
    pub fn for_dot(&self) -> Self {
        let mut cfg = (*self.client_config).clone();
        cfg.alpn_protocols = vec![b"dot".to_vec()];
        Self {
            client_config: Arc::new(cfg),
        }
    }

    /// Returns the underlying `rustls::ClientConfig`.
    #[must_use]
    pub fn client_config(&self) -> &Arc<ClientConfig> {
        &self.client_config
    }
}

/// Builds a strict `rustls::ServerConfig` backed by `rustls::crypto::ring::default_provider()`.
pub fn build_tls_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, NetError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::PolicyRejected(format!("TLS server version config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| NetError::PolicyRejected(format!("TLS server certificate invalid: {e}")))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds a validated `rustls::sign::CertifiedKey` from a certificate chain and private key,
/// failing closed if the private key cannot be parsed or does not match the leaf certificate.
pub fn certified_key_from_der(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<Arc<rustls::sign::CertifiedKey>, NetError> {
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| NetError::PolicyRejected(format!("TLS private key unsupported: {e}")))?;
    let ck = rustls::sign::CertifiedKey::new(cert_chain, signing_key);
    if let Err(err) = ck.keys_match() {
        return Err(NetError::PolicyRejected(format!(
            "TLS certificate and private key do not match: {err}"
        )));
    }
    Ok(Arc::new(ck))
}

/// Builds a strict `rustls::ServerConfig` backed by a dynamic
/// [`rustls::server::ResolvesServerCert`], enabling atomic live reloads of custom PEM
/// certificates without restarting the LAN HTTPS listener.
pub fn build_tls_server_config_with_resolver(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<ServerConfig>, NetError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::PolicyRejected(format!("TLS server version config failed: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedSpkiServerCertVerifier {
    expected_spki_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedSpkiServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let Some(actual) = extract_cert_spki_sha256(end_entity.as_ref()) else {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        };
        if !ct_eq_32(&actual, &self.expected_spki_sha256) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        // Validate certificate validity window (works for both CA-signed and self-signed certs).
        let (not_before, not_after) = extract_cert_validity_unix(end_entity.as_ref())
            .ok_or(TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let now_secs = now.as_secs();
        if now_secs < not_before {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_secs > not_after {
            return Err(TlsError::InvalidCertificate(CertificateError::Expired));
        }

        // Validate SAN / IP matching via `webpki::EndEntityCert` directly without requiring
        // `end_entity` to self-sign as its own root anchor.
        let ee = EndEntityCert::try_from(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        ee.verify_is_valid_for_subject_name(server_name)
            .map_err(|err| match err {
                webpki::Error::CertNotValidForName(_) | webpki::Error::UnsupportedNameType => {
                    TlsError::InvalidCertificate(CertificateError::NotValidForName)
                }
                _ => TlsError::InvalidCertificate(CertificateError::BadEncoding),
            })?;

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extracts the raw DER-encoded `SubjectPublicKeyInfo` sequence from an X.509 certificate.
#[must_use]
pub fn extract_cert_spki_bytes(cert_der: &[u8]) -> Option<&[u8]> {
    let (cert_tag, cert_body, rest) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    let mut cur = tbs_body;
    let first_tag = *cur.first()?;
    if first_tag == 0xA0 {
        // Explicit [0] version field present (v2/v3).
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 ASN.1 elements).
    for _ in 0..5_u8 {
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }
    let spki_start = cur;
    let (spki_tag, spki_val, after_spki) = read_der_tlv(spki_start)?;
    if spki_tag != 0x30 || spki_val.is_empty() {
        return None;
    }
    let total_spki_len = spki_start.len().checked_sub(after_spki.len())?;
    spki_start.get(..total_spki_len)
}

/// Computes the SHA-256 digest of an X.509 certificate's `SubjectPublicKeyInfo`.
#[must_use]
pub fn extract_cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_cert_spki_bytes(cert_der)?;
    Some(Sha256::digest(spki).into())
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2_usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = input.get(2..2_usize.checked_add(count)?)?;
        let mut acc = 0_usize;
        for &b in len_slice {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, 2_usize.checked_add(count)?)
    };
    let end = hdr_len.checked_add(len)?;
    let body = input.get(hdr_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, body, rest))
}

/// Extracts `(not_before, not_after)` UNIX epoch seconds from an X.509 DER certificate.
#[must_use]
pub fn extract_cert_validity_unix(cert_der: &[u8]) -> Option<(u64, u64)> {
    let (cert_tag, cert_body, rest) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut cur = tbs_body;
    if cur.first() == Some(&0xA0) {
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }
    // Skip serialNumber, signature, issuer (3 ASN.1 elements) to reach `validity`.
    for _ in 0..3_u8 {
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }
    let (val_tag, val_body, _) = read_der_tlv(cur)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_bytes, after_nb) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, after_na) = read_der_tlv(after_nb)?;
    if !after_na.is_empty() {
        return None;
    }
    let not_before = parse_x509_time_unix(nb_tag, nb_bytes)?;
    let not_after = parse_x509_time_unix(na_tag, na_bytes)?;
    Some((not_before, not_after))
}

fn parse_ascii_2(bytes: &[u8], start: usize) -> Option<u32> {
    let end = start.checked_add(2)?;
    let slice = bytes.get(start..end)?;
    let d0 = slice.first()?.checked_sub(b'0')?;
    let d1 = slice.get(1)?.checked_sub(b'0')?;
    if d0 > 9 || d1 > 9 {
        return None;
    }
    Some(
        u32::from(d0)
            .saturating_mul(10)
            .saturating_add(u32::from(d1)),
    )
}

fn parse_x509_time_unix(tag: u8, bytes: &[u8]) -> Option<u64> {
    let (year, off) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (13 bytes)
        0x17 if bytes.len() == 13 && bytes.get(12) == Some(&b'Z') => {
            let yy = parse_ascii_2(bytes, 0)?;
            let yr = if yy >= 50 {
                1900_u32.saturating_add(yy)
            } else {
                2000_u32.saturating_add(yy)
            };
            (yr, 2_usize)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
        0x18 if bytes.len() == 15 && bytes.get(14) == Some(&b'Z') => {
            let hi = parse_ascii_2(bytes, 0)?;
            let lo = parse_ascii_2(bytes, 2)?;
            (hi.saturating_mul(100).saturating_add(lo), 4_usize)
        }
        _ => return None,
    };

    let month = parse_ascii_2(bytes, off)?;
    let day = parse_ascii_2(bytes, off.checked_add(2)?)?;
    let hour = parse_ascii_2(bytes, off.checked_add(4)?)?;
    let minute = parse_ascii_2(bytes, off.checked_add(6)?)?;
    let second = parse_ascii_2(bytes, off.checked_add(8)?)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    civil_to_unix_secs(year, month, day, hour, minute, second)
}

fn civil_to_unix_secs(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<u64> {
    if year < 1970 {
        return None;
    }
    let y = i64::from(year).checked_sub(if month <= 2 { 1 } else { 0 })?;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = if month > 2 {
        i64::from(month).saturating_sub(3)
    } else {
        i64::from(month).saturating_add(9)
    };
    let doy = m_adj
        .saturating_mul(153)
        .saturating_add(2)
        .div_euclid(5)
        .saturating_add(i64::from(day))
        .saturating_sub(1);
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe.div_euclid(4))
        .saturating_sub(yoe.div_euclid(100))
        .saturating_add(doy);
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    if days < 0 {
        return None;
    }
    let days_u64 = u64::try_from(days).ok()?;
    days_u64
        .checked_mul(86_400)?
        .checked_add(u64::from(hour).saturating_mul(3_600))?
        .checked_add(u64::from(minute).saturating_mul(60))?
        .checked_add(u64::from(second))
}

/// Parses a DNS hostname or IP literal into a `rustls::pki_types::ServerName`.
pub fn parse_tls_server_name(host: &str) -> Result<ServerName<'static>, NetError> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(trimmed.to_owned())
        .map_err(|e| NetError::InvalidEndpoint(format!("invalid TLS server name '{host}': {e}")))
}

enum TlsRoleConn {
    Client(ClientConnection),
    Server(ServerConnection),
}

impl TlsRoleConn {
    fn is_handshaking(&self) -> bool {
        match self {
            Self::Client(c) => c.is_handshaking(),
            Self::Server(s) => s.is_handshaking(),
        }
    }

    fn wants_read(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_read(),
            Self::Server(s) => s.wants_read(),
        }
    }

    fn wants_write(&self) -> bool {
        match self {
            Self::Client(c) => c.wants_write(),
            Self::Server(s) => s.wants_write(),
        }
    }

    fn write_tls(&mut self, dst: &mut Vec<u8>) -> std::io::Result<usize> {
        match self {
            Self::Client(c) => c.write_tls(dst),
            Self::Server(s) => s.write_tls(dst),
        }
    }

    fn read_tls(&mut self, src: &mut Cursor<&[u8]>) -> std::io::Result<usize> {
        match self {
            Self::Client(c) => c.read_tls(src),
            Self::Server(s) => s.read_tls(src),
        }
    }

    fn process_new_packets(&mut self) -> Result<rustls::IoState, rustls::Error> {
        match self {
            Self::Client(c) => c.process_new_packets(),
            Self::Server(s) => s.process_new_packets(),
        }
    }

    fn read_app(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Client(c) => c.reader().read(buf),
            Self::Server(s) => s.reader().read(buf),
        }
    }

    fn write_app(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Client(c) => c.writer().write(buf),
            Self::Server(s) => s.writer().write(buf),
        }
    }

    fn flush_app(&mut self) -> std::io::Result<()> {
        match self {
            Self::Client(c) => c.writer().flush(),
            Self::Server(s) => s.writer().flush(),
        }
    }

    fn send_close_notify(&mut self) {
        match self {
            Self::Client(c) => c.send_close_notify(),
            Self::Server(s) => s.send_close_notify(),
        }
    }
}

struct SharedTlsStream {
    inner: Box<dyn TransportStream>,
    conn: TlsRoleConn,
    clean_eof: bool,
    transport_eof: bool,
    pending_wire: Vec<u8>,
    pending_offset: usize,
    wire_buf: Vec<u8>,
}

impl SharedTlsStream {
    fn has_pending_wire(&self) -> bool {
        self.pending_offset < self.pending_wire.len()
    }

    fn feed_pending_tls(&mut self) -> Result<usize, NetError> {
        let mut total_consumed = 0_usize;
        while let Some(slice) = self.pending_wire.get(self.pending_offset..) {
            if slice.is_empty() {
                break;
            }
            let mut cursor = Cursor::new(slice);
            let n_read = self.conn.read_tls(&mut cursor).map_err(|e| NetError::Io {
                kind: e.kind(),
                message: format!("TLS read_tls failed: {e}"),
            })?;
            if n_read == 0 {
                // Deframer or plaintext buffer full; stop spinning and drain plaintext first.
                break;
            }
            self.pending_offset = self.pending_offset.saturating_add(n_read);
            total_consumed = total_consumed.saturating_add(n_read);
            let state = self.conn.process_new_packets().map_err(|e| {
                NetError::PolicyRejected(format!("TLS verification/record error: {e}"))
            })?;
            if state.peer_has_closed() {
                self.clean_eof = true;
            }
            if state.plaintext_bytes_to_read() > 0 {
                break;
            }
        }
        if !self.has_pending_wire() {
            self.pending_wire.clear();
            self.pending_offset = 0;
        } else if self.pending_offset > 8 * 1024 {
            self.pending_wire.drain(..self.pending_offset);
            self.pending_offset = 0;
        }
        Ok(total_consumed)
    }

    async fn complete_handshake(&mut self) -> Result<(), NetError> {
        while self.conn.is_handshaking() {
            self.flush_tls_outbound().await?;
            if !self.conn.is_handshaking() {
                break;
            }
            if self.conn.wants_read() {
                let got = self.read_tls_inbound().await?;
                if got == 0 {
                    return Err(NetError::ConnectionReset);
                }
            }
        }
        self.flush_tls_outbound().await?;
        Ok(())
    }

    async fn flush_tls_outbound(&mut self) -> Result<(), NetError> {
        let mut out = Vec::new();
        let mut wrote_any = false;
        while self.conn.wants_write() {
            out.clear();
            self.conn.write_tls(&mut out).map_err(|e| NetError::Io {
                kind: e.kind(),
                message: format!("TLS write_tls failed: {e}"),
            })?;
            if out.is_empty() {
                break;
            }
            wrote_any = true;
            write_all_stream(&mut *self.inner, &out).await?;
        }
        if wrote_any {
            self.inner.flush().await?;
        }
        Ok(())
    }

    async fn read_tls_inbound(&mut self) -> Result<usize, NetError> {
        if self.has_pending_wire() {
            let consumed = self.feed_pending_tls()?;
            if consumed > 0 {
                return Ok(consumed);
            }
            // Buffered wire bytes remain, `read_tls()` returned 0, and caller has no plaintext to drain.
            return Err(NetError::ConnectionReset);
        }
        if self.transport_eof {
            return Ok(0);
        }

        if self.wire_buf.len() < 16 * 1024 {
            self.wire_buf.resize(16 * 1024, 0_u8);
        }
        let n = self.inner.read(&mut self.wire_buf).await?;
        if n == 0 {
            self.transport_eof = true;
            return Ok(0);
        }
        let Some(slice) = self.wire_buf.get(..n) else {
            return Err(NetError::ConnectionReset);
        };
        self.pending_wire.extend_from_slice(slice);
        let _ = self.feed_pending_tls()?;
        Ok(n)
    }

    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            loop {
                match self.conn.read_app(buf) {
                    Ok(0) => {
                        if self.clean_eof {
                            return Ok(0);
                        }
                        return Err(NetError::ConnectionReset);
                    }
                    Ok(n) => return Ok(n),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        if self.clean_eof {
                            return Ok(0);
                        }
                        self.flush_tls_outbound().await?;
                        let n = self.read_tls_inbound().await?;
                        if n == 0 {
                            match self.conn.read_app(buf) {
                                Ok(0) => {
                                    if self.clean_eof {
                                        return Ok(0);
                                    }
                                    return Err(NetError::ConnectionReset);
                                }
                                Ok(m) => return Ok(m),
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::UnexpectedEof
                                    ) =>
                                {
                                    if self.clean_eof {
                                        return Ok(0);
                                    }
                                    return Err(NetError::ConnectionReset);
                                }
                                Err(e) => {
                                    return Err(NetError::Io {
                                        kind: e.kind(),
                                        message: format!("TLS reader error: {e}"),
                                    });
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Err(NetError::ConnectionReset);
                    }
                    Err(err) => {
                        return Err(NetError::Io {
                            kind: err.kind(),
                            message: format!("TLS reader error: {err}"),
                        });
                    }
                }
            }
        })
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        Box::pin(async move {
            if buf.is_empty() {
                return Ok(0);
            }
            let written = self.conn.write_app(buf).map_err(|e| NetError::Io {
                kind: e.kind(),
                message: format!("TLS writer error: {e}"),
            })?;
            self.flush_tls_outbound().await?;
            Ok(written)
        })
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            let _ = self.conn.flush_app();
            self.flush_tls_outbound().await?;
            self.inner.flush().await
        })
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        Box::pin(async move {
            self.conn.send_close_notify();
            let _ = self.flush_tls_outbound().await;
            self.inner.shutdown().await
        })
    }
}

/// Strict `rustls` TLS client session running on top of any [`TransportStream`].
pub struct RustlsTransportStream {
    tls: SharedTlsStream,
}

impl RustlsTransportStream {
    /// Performs a full TLS handshake over `inner` validating chain and `server_name`.
    pub async fn connect(
        inner: Box<dyn TransportStream>,
        tls: &StrictTlsConfig,
        server_name: &str,
    ) -> Result<Self, NetError> {
        let sni = parse_tls_server_name(server_name)?;
        let conn = ClientConnection::new(Arc::clone(tls.client_config()), sni)
            .map_err(|e| NetError::PolicyRejected(format!("TLS init failed: {e}")))?;
        let mut shared = SharedTlsStream {
            inner,
            conn: TlsRoleConn::Client(conn),
            clean_eof: false,
            transport_eof: false,
            pending_wire: Vec::new(),
            pending_offset: 0,
            wire_buf: vec![0_u8; 16 * 1024],
        };
        shared.complete_handshake().await?;
        Ok(Self { tls: shared })
    }
}

impl TransportStream for RustlsTransportStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        self.tls.read(buf)
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        self.tls.write(buf)
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.tls.flush()
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.tls.shutdown()
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.inner.local_addr()
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.inner.peer_addr()
    }

    fn verify_binding(&self) -> Result<(), NetError> {
        self.tls.inner.verify_binding()
    }
}

/// Strict `rustls` TLS server session running on top of any [`TransportStream`].
pub struct RustlsServerStream {
    tls: SharedTlsStream,
}

impl RustlsServerStream {
    /// Performs a full server-side TLS handshake over `inner`.
    pub async fn accept(
        inner: Box<dyn TransportStream>,
        server_config: Arc<ServerConfig>,
    ) -> Result<Self, NetError> {
        let conn = ServerConnection::new(server_config)
            .map_err(|e| NetError::PolicyRejected(format!("TLS server init failed: {e}")))?;
        let mut shared = SharedTlsStream {
            inner,
            conn: TlsRoleConn::Server(conn),
            clean_eof: false,
            transport_eof: false,
            pending_wire: Vec::new(),
            pending_offset: 0,
            wire_buf: vec![0_u8; 16 * 1024],
        };
        shared.complete_handshake().await?;
        Ok(Self { tls: shared })
    }

    #[cfg(test)]
    pub(crate) fn handshake_kind(&self) -> Option<rustls::HandshakeKind> {
        match &self.tls.conn {
            TlsRoleConn::Server(conn) => conn.handshake_kind(),
            TlsRoleConn::Client(conn) => conn.handshake_kind(),
        }
    }

    #[cfg(test)]
    pub(crate) fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.tls.conn {
            TlsRoleConn::Server(conn) => conn.alpn_protocol(),
            TlsRoleConn::Client(conn) => conn.alpn_protocol(),
        }
    }
}

impl TransportStream for RustlsServerStream {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        self.tls.read(buf)
    }

    fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
        self.tls.write(buf)
    }

    fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.tls.flush()
    }

    fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
        self.tls.shutdown()
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.inner.local_addr()
    }

    fn peer_addr(&self) -> Result<SocketAddr, NetError> {
        self.tls.inner.peer_addr()
    }

    fn verify_binding(&self) -> Result<(), NetError> {
        self.tls.inner.verify_binding()
    }
}

/// Writes all bytes of `buf` onto a [`TransportStream`].
pub async fn write_all_stream(
    stream: &mut dyn TransportStream,
    buf: &[u8],
) -> Result<(), NetError> {
    let mut offset = 0_usize;
    while offset < buf.len() {
        let Some(slice) = buf.get(offset..) else {
            break;
        };
        let n = stream.write(slice).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        offset = offset.saturating_add(n);
    }
    Ok(())
}

/// Reads exactly `buf.len()` bytes from a [`TransportStream`].
pub async fn read_exact_stream(
    stream: &mut dyn TransportStream,
    buf: &mut [u8],
) -> Result<(), NetError> {
    let mut offset = 0_usize;
    while offset < buf.len() {
        let Some(slice) = buf.get_mut(offset..) else {
            break;
        };
        let n = stream.read(slice).await?;
        if n == 0 {
            return Err(NetError::ConnectionReset);
        }
        offset = offset.saturating_add(n);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::sync::Notify;

    use super::*;

    struct MemPipeSide {
        rx: Arc<Mutex<VecDeque<u8>>>,
        rx_closed: Arc<std::sync::atomic::AtomicBool>,
        rx_notify: Arc<Notify>,
        tx: Arc<Mutex<VecDeque<u8>>>,
        tx_closed: Arc<std::sync::atomic::AtomicBool>,
        tx_notify: Arc<Notify>,
    }

    fn mem_stream_pair() -> (Box<dyn TransportStream>, Box<dyn TransportStream>) {
        let a_to_b = Arc::new(Mutex::new(VecDeque::new()));
        let b_to_a = Arc::new(Mutex::new(VecDeque::new()));
        let a_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let b_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let a_notify = Arc::new(Notify::new());
        let b_notify = Arc::new(Notify::new());

        let side_a = MemPipeSide {
            rx: Arc::clone(&b_to_a),
            rx_closed: Arc::clone(&b_closed),
            rx_notify: Arc::clone(&b_notify),
            tx: Arc::clone(&a_to_b),
            tx_closed: Arc::clone(&a_closed),
            tx_notify: Arc::clone(&a_notify),
        };
        let side_b = MemPipeSide {
            rx: a_to_b,
            rx_closed: a_closed,
            rx_notify: a_notify,
            tx: b_to_a,
            tx_closed: b_closed,
            tx_notify: b_notify,
        };
        (Box::new(side_a), Box::new(side_b))
    }

    impl TransportStream for MemPipeSide {
        fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
            Box::pin(async move {
                loop {
                    let notified = self.rx_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    {
                        let mut q = self
                            .rx
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if !q.is_empty() {
                            let take = q.len().min(buf.len());
                            for slot in buf.iter_mut().take(take) {
                                if let Some(b) = q.pop_front() {
                                    *slot = b;
                                }
                            }
                            return Ok(take);
                        }
                        if self.rx_closed.load(std::sync::atomic::Ordering::Acquire) {
                            return Ok(0);
                        }
                    }
                    notified.await;
                }
            })
        }

        fn write<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<usize, NetError>> {
            Box::pin(async move {
                if self.tx_closed.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(NetError::BrokenPipe);
                }
                {
                    let mut q = self
                        .tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    q.extend(buf);
                }
                self.tx_notify.notify_waiters();
                Ok(buf.len())
            })
        }

        fn flush(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
            Box::pin(async { Ok(()) })
        }

        fn shutdown(&mut self) -> BoxFuture<'_, Result<(), NetError>> {
            Box::pin(async move {
                self.tx_closed
                    .store(true, std::sync::atomic::Ordering::Release);
                self.tx_notify.notify_waiters();
                Ok(())
            })
        }

        fn local_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 10000)))
        }

        fn peer_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 10001)))
        }
    }

    #[test]
    fn pinned_spki_verifier_accepts_ca_signed_and_self_signed_and_rejects_bad() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let Ok(ca_key) = KeyPair::generate() else {
            panic!("generate ca key");
        };
        let Ok(ca_cert) = ca_params.self_signed(&ca_key) else {
            panic!("self-sign ca");
        };
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        let Ok(mut leaf_params) = CertificateParams::new(vec!["tracker.example".to_owned()]) else {
            panic!("leaf params");
        };
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(leaf_key) = KeyPair::generate() else {
            panic!("leaf key");
        };
        let Ok(ca_signed_leaf) = leaf_params.signed_by(&leaf_key, &ca_issuer) else {
            panic!("sign leaf");
        };
        let Ok(self_signed_leaf) = leaf_params.self_signed(&leaf_key) else {
            panic!("self-sign leaf");
        };

        let ca_leaf_der = CertificateDer::from(ca_signed_leaf.der().to_vec());
        let self_leaf_der = CertificateDer::from(self_signed_leaf.der().to_vec());
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());
        let Some(pin) = extract_cert_spki_sha256(ca_leaf_der.as_ref()) else {
            panic!("extract SPKI");
        };
        assert_eq!(extract_cert_spki_sha256(self_leaf_der.as_ref()), Some(pin));

        let verifier = PinnedSpkiServerCertVerifier {
            expected_spki_sha256: pin,
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        };
        let Ok(good_name) = ServerName::try_from("tracker.example".to_owned()) else {
            panic!("server name");
        };
        let Ok(bad_name) = ServerName::try_from("wrong.example".to_owned()) else {
            panic!("bad server name");
        };
        let valid_now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_760_000_000));
        let expired_now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(2_500_000_000));

        assert!(
            verifier
                .verify_server_cert(&ca_leaf_der, &[ca_der], &good_name, &[], valid_now)
                .is_ok(),
            "CA-signed leaf with matching SPKI + SAN + validity must pass"
        );
        assert!(
            verifier
                .verify_server_cert(&self_leaf_der, &[], &good_name, &[], valid_now)
                .is_ok(),
            "self-signed leaf with matching SPKI + SAN + validity must pass"
        );
        assert!(
            verifier
                .verify_server_cert(&ca_leaf_der, &[], &bad_name, &[], valid_now)
                .is_err(),
            "mismatched SAN must fail"
        );
        assert!(
            verifier
                .verify_server_cert(&ca_leaf_der, &[], &good_name, &[], expired_now)
                .is_err(),
            "expired certificate must fail"
        );

        let wrong_verifier = PinnedSpkiServerCertVerifier {
            expected_spki_sha256: [0xAB_u8; 32],
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        };
        assert!(
            wrong_verifier
                .verify_server_cert(&ca_leaf_der, &[], &good_name, &[], valid_now)
                .is_err(),
            "mismatched SPKI pin must fail"
        );
    }

    #[tokio::test]
    async fn tls_burst_over_16kib_does_not_spin_and_truncated_eof_errors() {
        let Ok(mut params) = CertificateParams::new(vec!["localhost".to_owned()]) else {
            panic!("cert params");
        };
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp) = KeyPair::generate() else {
            panic!("keypair");
        };
        let Ok(cert) = params.self_signed(&kp) else {
            panic!("self-signed");
        };
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let Some(spki) = extract_cert_spki_sha256(cert_der.as_ref()) else {
            panic!("spki");
        };
        let Ok(srv_cfg) = build_tls_server_config(vec![cert_der], key_der) else {
            panic!("server cfg");
        };
        let Ok(cli_cfg) = StrictTlsConfig::with_pinned_spki_sha256(spki) else {
            panic!("client cfg");
        };

        // 1. >16 KiB burst read (128 KiB) must drain cleanly in 1 KiB chunks with zero livelock.
        let (c_pipe, s_pipe) = mem_stream_pair();
        let payload: Vec<u8> = (0..128 * 1024_usize)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let payload_srv = payload.clone();
        let srv_task = tokio::spawn(async move {
            let mut srv = match tokio::time::timeout(
                std::time::Duration::from_secs(2),
                RustlsServerStream::accept(s_pipe, srv_cfg.clone()),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => panic!("server accept error: {e:?}"),
                Err(_) => panic!("server accept timed out"),
            };
            let _ = write_all_stream(&mut srv, &payload_srv).await;
            let _ = srv.flush().await;
            let _ = srv.shutdown().await;
        });

        let mut cli = match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            RustlsTransportStream::connect(c_pipe, &cli_cfg, "localhost"),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => panic!("client connect error: {e:?}"),
            Err(_) => {
                let _ = srv_task.await;
                panic!("client connect timed out");
            }
        };
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_secs(5), cli.read(&mut chunk)).await
            else {
                panic!(
                    "clean burst read timed out or failed (got {} bytes)",
                    received.len()
                );
            };
            if n == 0 {
                break;
            }
            if let Some(s) = chunk.get(..n) {
                received.extend_from_slice(s);
            }
        }
        assert_eq!(received, payload);
        let _ = srv_task.await;

        // 2. Truncated TCP EOF without TLS close_notify must return Err(ConnectionReset).
        let (c_pipe2, s_pipe2) = mem_stream_pair();
        let Ok(mut params2) = CertificateParams::new(vec!["localhost".to_owned()]) else {
            panic!("cert params2");
        };
        params2.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params2.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let Ok(kp2) = KeyPair::generate() else {
            panic!("keypair2");
        };
        let Ok(cert2) = params2.self_signed(&kp2) else {
            panic!("self-signed2");
        };
        let cert_der2 = CertificateDer::from(cert2.der().to_vec());
        let key_der2 = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp2.serialize_der()));
        let Some(spki2) = extract_cert_spki_sha256(cert_der2.as_ref()) else {
            panic!("spki2");
        };
        let Ok(srv_cfg2) = build_tls_server_config(vec![cert_der2], key_der2) else {
            panic!("server cfg2");
        };
        let Ok(cli_cfg2) = StrictTlsConfig::with_pinned_spki_sha256(spki2) else {
            panic!("client cfg2");
        };

        let srv_trunc = tokio::spawn(async move {
            let Ok(Ok(mut srv)) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                RustlsServerStream::accept(s_pipe2, srv_cfg2),
            )
            .await
            else {
                panic!("server accept2 timed out or failed");
            };
            let _ = write_all_stream(&mut srv, b"partial-before-drop").await;
            let _ = srv.flush().await;
            // Drop raw transport WITHOUT TLS close_notify!
            let _ = srv.tls.inner.shutdown().await;
        });

        let Ok(Ok(mut cli2)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            RustlsTransportStream::connect(c_pipe2, &cli_cfg2, "localhost"),
        )
        .await
        else {
            panic!("client connect2 timed out or failed");
        };
        let mut got_partial = Vec::new();
        let mut buf2 = [0_u8; 64];
        let eof_err = loop {
            let Ok(res) =
                tokio::time::timeout(std::time::Duration::from_secs(5), cli2.read(&mut buf2)).await
            else {
                panic!(
                    "part 2 cli2.read timed out (got {} bytes)",
                    got_partial.len()
                );
            };
            match res {
                Ok(0) => panic!("truncated TLS stream without close_notify must NOT return Ok(0)"),
                Ok(n) => {
                    if let Some(s) = buf2.get(..n) {
                        got_partial.extend_from_slice(s);
                    }
                }
                Err(e) => break e,
            }
        };
        assert_eq!(got_partial, b"partial-before-drop");
        assert!(matches!(eof_err, NetError::ConnectionReset));
        let _ = srv_trunc.await;
    }

    #[test]
    fn shared_tls_stream_read_future_size_is_compact() {
        fn check_read_fut_size(stream: &mut RustlsTransportStream, buf: &mut [u8]) -> usize {
            let fut = stream.read(buf);
            std::mem::size_of_val(&fut)
        }
        let _fn_ptr: fn(&mut RustlsTransportStream, &mut [u8]) -> usize = check_read_fut_size;
        assert!(std::mem::size_of::<BoxFuture<'_, Result<usize, NetError>>>() <= 64);
        assert!(std::mem::size_of::<SharedTlsStream>() < 4096);
    }

    async fn run_two_sequential_tls_conns(
        srv_cfg: Arc<ServerConfig>,
        cli_cfg: &StrictTlsConfig,
    ) -> (Option<rustls::HandshakeKind>, Option<rustls::HandshakeKind>) {
        let mut kinds = Vec::with_capacity(2);
        for _ in 0..2 {
            let (c_pipe, s_pipe) = mem_stream_pair();
            let srv_cfg_c = Arc::clone(&srv_cfg);
            let srv_task = tokio::spawn(async move {
                let Ok(Ok(mut srv)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    RustlsServerStream::accept(s_pipe, srv_cfg_c),
                )
                .await
                else {
                    panic!("server accept timed out or failed");
                };
                let kind = srv.handshake_kind();
                let _ = write_all_stream(&mut srv, b"ok").await;
                let _ = srv.flush().await;
                let _ = srv.shutdown().await;
                kind
            });

            let Ok(Ok(mut cli)) = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                RustlsTransportStream::connect(c_pipe, cli_cfg, "localhost"),
            )
            .await
            else {
                panic!("client connect timed out or failed");
            };
            let mut buf = [0_u8; 8];
            let mut got = Vec::new();
            loop {
                let Ok(Ok(n)) =
                    tokio::time::timeout(std::time::Duration::from_secs(5), cli.read(&mut buf))
                        .await
                else {
                    panic!("client read failed");
                };
                if n == 0 {
                    break;
                }
                if let Some(s) = buf.get(..n) {
                    got.extend_from_slice(s);
                }
            }
            assert_eq!(got, b"ok");
            let kind = srv_task.await.unwrap_or(None);
            kinds.push(kind);
        }
        (
            kinds.first().copied().flatten(),
            kinds.get(1).copied().flatten(),
        )
    }

    #[tokio::test]
    async fn strict_tls_disables_session_resumption_across_sequential_connections() {
        let mut params = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap_or_else(|e| panic!("cert params: {e}"));
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 1, 1);
        let kp = KeyPair::generate().unwrap_or_else(|e| panic!("keypair: {e}"));
        let cert = params
            .self_signed(&kp)
            .unwrap_or_else(|e| panic!("self-signed: {e}"));
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let spki =
            extract_cert_spki_sha256(cert_der.as_ref()).unwrap_or_else(|| panic!("extract spki"));
        let srv_cfg = build_tls_server_config(vec![cert_der.clone()], key_der)
            .unwrap_or_else(|e| panic!("server cfg: {e}"));

        // Negative control: default rustls ClientConfig resumes on the 2nd sequential connection.
        let mut roots = RootCertStore::empty();
        roots
            .add(cert_der.clone())
            .unwrap_or_else(|e| panic!("add root: {e}"));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut raw_resuming_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|e| panic!("tls versions: {e}"))
            .with_root_certificates(roots)
            .with_no_client_auth();
        raw_resuming_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let resuming_cli = StrictTlsConfig {
            client_config: Arc::new(raw_resuming_cfg),
        };
        let (k1_res, k2_res) =
            run_two_sequential_tls_conns(Arc::clone(&srv_cfg), &resuming_cli).await;
        assert_eq!(k1_res, Some(rustls::HandshakeKind::Full));
        assert_eq!(k2_res, Some(rustls::HandshakeKind::Resumed));

        // Custom-roots StrictTlsConfig must force Full handshakes on every connection.
        let strict_roots = StrictTlsConfig::with_custom_roots([cert_der])
            .unwrap_or_else(|e| panic!("strict custom roots: {e}"));
        let (k1_roots, k2_roots) =
            run_two_sequential_tls_conns(Arc::clone(&srv_cfg), &strict_roots).await;
        assert_eq!(k1_roots, Some(rustls::HandshakeKind::Full));
        assert_eq!(k2_roots, Some(rustls::HandshakeKind::Full));

        // Pinned-SPKI StrictTlsConfig must also force Full handshakes on every connection.
        let strict_pinned = StrictTlsConfig::with_pinned_spki_sha256(spki)
            .unwrap_or_else(|e| panic!("strict pinned spki: {e}"));
        let (k1_pin, k2_pin) = run_two_sequential_tls_conns(srv_cfg, &strict_pinned).await;
        assert_eq!(k1_pin, Some(rustls::HandshakeKind::Full));
        assert_eq!(k2_pin, Some(rustls::HandshakeKind::Full));
    }

    #[test]
    fn strict_tls_for_dot_sets_dot_alpn_without_mutating_http_config() {
        let http_tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init: {e}"));
        assert_eq!(
            http_tls.client_config().alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );

        let dot_tls = http_tls.for_dot();
        assert_eq!(
            dot_tls.client_config().alpn_protocols,
            vec![b"dot".to_vec()]
        );
        assert_eq!(
            http_tls.client_config().alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );

        let pinned = StrictTlsConfig::with_pinned_spki_sha256([0xAB_u8; 32])
            .unwrap_or_else(|e| panic!("pinned init: {e}"));
        assert_eq!(
            pinned.for_dot().client_config().alpn_protocols,
            vec![b"dot".to_vec()]
        );
    }
}
