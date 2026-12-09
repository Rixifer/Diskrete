//! Shared test PKI (Ed25519 X.509 v3 DER generator), TLS server acceptor,
//! and mock SOCKS5 / HTTP CONNECT / DoH / DoT servers for `bt-net` tests and
//! `netns` leak verification.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bt_net::{
    NetError, ProxyAuth, TargetEndpoint, TransportDatagram, TransportListener, TransportStream,
    decode_dns_response, encode_dns_query,
};
use ed25519_dalek::{Signer, SigningKey};
use rustls::ServerConfig;
use rustls::ServerConnection;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::Mutex;

/// Generated X.509 v3 Ed25519 CA + Server certificate bundle for strict `rustls` tests.
pub struct TestPki {
    pub ca_cert_der: CertificateDer<'static>,
    pub server_cert_der: CertificateDer<'static>,
    pub server_key_der: PrivateKeyDer<'static>,
    pub client_tls: bt_net::StrictTlsConfig,
    pub server_config: Arc<ServerConfig>,
}

impl TestPki {
    /// Generates a deterministic self-signed CA + signed end-entity server certificate
    /// valid for `dns_sans` and `ip_sans`.
    pub fn generate(dns_sans: &[&str], ip_sans: &[IpAddr]) -> Result<Self, String> {
        let ca_seed: [u8; 32] = [0x11_u8; 32];
        let srv_seed: [u8; 32] = [0x22_u8; 32];
        let ca_key = SigningKey::from_bytes(&ca_seed);
        let srv_key = SigningKey::from_bytes(&srv_seed);

        let ca_cert = build_x509_v3_cert(
            1,
            "bt-test-ca",
            "bt-test-ca",
            ca_key.verifying_key().as_bytes(),
            &ca_key,
            true,
            &[],
            &[],
        );
        let srv_cert = build_x509_v3_cert(
            2,
            "bt-test-ca",
            "bt-test-server",
            srv_key.verifying_key().as_bytes(),
            &ca_key,
            false,
            dns_sans,
            ip_sans,
        );

        let ca_cert_der = CertificateDer::from(ca_cert);
        let server_cert_der = CertificateDer::from(srv_cert);
        let server_pkcs8 = build_ed25519_pkcs8_v1(&srv_seed);
        let server_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_pkcs8));

        let client_tls = bt_net::StrictTlsConfig::with_custom_roots([ca_cert_der.clone()])
            .map_err(|e| format!("client tls config failed: {e}"))?;

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("server tls versions failed: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![server_cert_der.clone()], server_key_der.clone_key())
            .map_err(|e| format!("server cert load failed: {e}"))?;

        Ok(Self {
            ca_cert_der,
            server_cert_der,
            server_key_der,
            client_tls,
            server_config: Arc::new(server_cfg),
        })
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len().saturating_add(4));
    out.push(tag);
    if val.len() < 128 {
        out.push(u8::try_from(val.len()).unwrap_or(0));
    } else if val.len() <= 255 {
        out.push(0x81);
        out.push(u8::try_from(val.len()).unwrap_or(0));
    } else {
        out.push(0x82);
        let hi = u8::try_from((val.len() >> 8) & 0xFF).unwrap_or(0);
        let lo = u8::try_from(val.len() & 0xFF).unwrap_or(0);
        out.push(hi);
        out.push(lo);
    }
    out.extend_from_slice(val);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112
    vec![0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]
}

fn der_name(cn: &str) -> Vec<u8> {
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
    let utf8_cn = der_tlv(0x0C, cn.as_bytes());
    let atv = der_seq(&[&oid_cn, &utf8_cn]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn build_ed25519_pkcs8_v1(seed: &[u8; 32]) -> Vec<u8> {
    let version = [0x02, 0x01, 0x00];
    let alg = der_ed25519_alg_id();
    let inner_key = der_tlv(0x04, seed);
    let outer_key = der_tlv(0x04, &inner_key);
    der_seq(&[&version, &alg, &outer_key])
}

#[allow(clippy::too_many_arguments)]
fn build_x509_v3_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pubkey: &[u8; 32],
    issuer_signing_key: &SigningKey,
    is_ca: bool,
    dns_sans: &[&str],
    ip_sans: &[IpAddr],
) -> Vec<u8> {
    let version = [0xA0, 0x03, 0x02, 0x01, 0x02]; // [0] EXPLICIT INTEGER 2 (v3)
    let serial_der = [0x02, 0x01, serial];
    let alg = der_ed25519_alg_id();
    let issuer = der_name(issuer_cn);
    let validity = der_seq(&[
        &der_tlv(0x17, b"200101000000Z"),
        &der_tlv(0x17, b"400101000000Z"),
    ]);
    let subject = der_name(subject_cn);
    let spki = der_seq(&[&alg, &der_bit_string(subject_pubkey)]);

    let mut ext_list: Vec<Vec<u8>> = Vec::new();
    // BasicConstraints (2.5.29.19) critical=TRUE
    let bc_val = if is_ca {
        vec![0x30, 0x03, 0x01, 0x01, 0xFF]
    } else {
        vec![0x30, 0x00]
    };
    ext_list.push(der_seq(&[
        &[0x06, 0x03, 0x55, 0x1D, 0x13],
        &[0x01, 0x01, 0xFF],
        &der_tlv(0x04, &bc_val),
    ]));

    if is_ca {
        // KeyUsage (2.5.29.15) critical=TRUE: keyCertSign | cRLSign
        ext_list.push(der_seq(&[
            &[0x06, 0x03, 0x55, 0x1D, 0x0F],
            &[0x01, 0x01, 0xFF],
            &der_tlv(0x04, &[0x03, 0x02, 0x01, 0x06]),
        ]));
    } else {
        // KeyUsage: digitalSignature (0x80, 7 unused bits -> 03 02 07 80)
        ext_list.push(der_seq(&[
            &[0x06, 0x03, 0x55, 0x1D, 0x0F],
            &[0x01, 0x01, 0xFF],
            &der_tlv(0x04, &[0x03, 0x02, 0x07, 0x80]),
        ]));
        // ExtendedKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
        let server_auth_oid = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        let eku_seq = der_seq(&[&server_auth_oid]);
        ext_list.push(der_seq(&[
            &[0x06, 0x03, 0x55, 0x1D, 0x25],
            &der_tlv(0x04, &eku_seq),
        ]));
        // SubjectAltName (2.5.29.17)
        let mut san_entries: Vec<Vec<u8>> = Vec::new();
        for &dns in dns_sans {
            san_entries.push(der_tlv(0x82, dns.as_bytes()));
        }
        for &ip in ip_sans {
            match ip {
                IpAddr::V4(v4) => san_entries.push(der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => san_entries.push(der_tlv(0x87, &v6.octets())),
            }
        }
        let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
        let san_seq = der_seq(&san_refs);
        ext_list.push(der_seq(&[
            &[0x06, 0x03, 0x55, 0x1D, 0x11],
            &der_tlv(0x04, &san_seq),
        ]));
    }

    let ext_refs: Vec<&[u8]> = ext_list.iter().map(Vec::as_slice).collect();
    let exts_seq = der_seq(&ext_refs);
    let exts_tagged = der_tlv(0xA3, &exts_seq);

    let tbs = der_seq(&[
        &version,
        &serial_der,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &exts_tagged,
    ]);

    let sig = issuer_signing_key.sign(&tbs);
    der_seq(&[&tbs, &alg, &der_bit_string(&sig.to_bytes())])
}

/// TLS server stream running over any `Box<dyn TransportStream>`.
pub struct RustlsServerStream {
    pub inner: Box<dyn TransportStream>,
    pub conn: ServerConnection,
}

impl RustlsServerStream {
    /// Performs a TLS server handshake over `inner`.
    pub async fn accept(
        mut inner: Box<dyn TransportStream>,
        cfg: Arc<ServerConfig>,
    ) -> Result<Self, NetError> {
        let mut conn = ServerConnection::new(cfg)
            .map_err(|e| NetError::PolicyRejected(format!("TLS server init failed: {e}")))?;

        while conn.is_handshaking() {
            flush_server_tls(&mut *inner, &mut conn).await?;
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let n = read_server_tls(&mut *inner, &mut conn).await?;
                if n == 0 {
                    return Err(NetError::ConnectionReset);
                }
            }
        }
        flush_server_tls(&mut *inner, &mut conn).await?;
        Ok(Self { inner, conn })
    }

    pub async fn read_all_app_bytes(&mut self, buf: &mut Vec<u8>) -> Result<(), NetError> {
        let mut tmp = [0_u8; 4096];
        loop {
            match self.conn.reader().read(&mut tmp) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if let Some(s) = tmp.get(..n) {
                        buf.extend_from_slice(s);
                    }
                    if !buf.is_empty() {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    flush_server_tls(&mut *self.inner, &mut self.conn).await?;
                    let n = read_server_tls(&mut *self.inner, &mut self.conn).await?;
                    if n == 0 {
                        return Ok(());
                    }
                }
                Err(e) => {
                    return Err(NetError::Io {
                        kind: e.kind(),
                        message: e.to_string(),
                    });
                }
            }
        }
    }

    pub async fn write_all_app(&mut self, data: &[u8]) -> Result<(), NetError> {
        let _ = self.conn.writer().write_all(data);
        let _ = self.conn.writer().flush();
        flush_server_tls(&mut *self.inner, &mut self.conn).await?;
        Ok(())
    }
}

async fn flush_server_tls(
    stream: &mut dyn TransportStream,
    conn: &mut ServerConnection,
) -> Result<(), NetError> {
    let mut out = Vec::new();
    while conn.wants_write() {
        out.clear();
        conn.write_tls(&mut out).map_err(|e| NetError::Io {
            kind: e.kind(),
            message: e.to_string(),
        })?;
        if out.is_empty() {
            break;
        }
        write_all_raw(stream, &out).await?;
    }
    if !out.is_empty() {
        stream.flush().await?;
    }
    Ok(())
}

async fn read_server_tls(
    stream: &mut dyn TransportStream,
    conn: &mut ServerConnection,
) -> Result<usize, NetError> {
    let mut wire = [0_u8; 16 * 1024];
    let n = stream.read(&mut wire).await?;
    if n == 0 {
        return Ok(0);
    }
    let Some(slice) = wire.get(..n) else {
        return Ok(0);
    };
    let mut cursor = Cursor::new(slice);
    while cursor.position() < u64::try_from(slice.len()).unwrap_or(u64::MAX) {
        conn.read_tls(&mut cursor).map_err(|e| NetError::Io {
            kind: e.kind(),
            message: e.to_string(),
        })?;
        conn.process_new_packets()
            .map_err(|e| NetError::PolicyRejected(format!("TLS server packet error: {e}")))?;
    }
    Ok(n)
}

pub async fn write_all_raw(stream: &mut dyn TransportStream, data: &[u8]) -> Result<(), NetError> {
    let mut off = 0_usize;
    while off < data.len() {
        let Some(s) = data.get(off..) else {
            break;
        };
        let n = stream.write(s).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        off = off.saturating_add(n);
    }
    Ok(())
}

pub async fn read_exact_raw(
    stream: &mut dyn TransportStream,
    buf: &mut [u8],
) -> Result<(), NetError> {
    let mut off = 0_usize;
    while off < buf.len() {
        let Some(s) = buf.get_mut(off..) else {
            break;
        };
        let n = stream.read(s).await?;
        if n == 0 {
            return Err(NetError::ConnectionReset);
        }
        off = off.saturating_add(n);
    }
    Ok(())
}

/// Builds an RFC 1035 DNS wire-format answer for a received query buffer.
pub fn build_dns_answer_for_query(
    query: &[u8],
    records: &BTreeMap<String, Vec<IpAddr>>,
) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let id_hi = *query.first()?;
    let id_lo = *query.get(1)?;
    let mut pos = 12_usize;
    let mut labels = Vec::new();
    loop {
        let &len = query.get(pos)?;
        pos = pos.saturating_add(1);
        if len == 0 {
            break;
        }
        let end = pos.checked_add(usize::from(len))?;
        let lbl = core::str::from_utf8(query.get(pos..end)?).ok()?;
        labels.push(lbl.to_ascii_lowercase());
        pos = end;
    }
    let qtype_bytes: [u8; 2] = query.get(pos..pos.saturating_add(2))?.try_into().ok()?;
    let qtype = u16::from_be_bytes(qtype_bytes);
    let q_end = pos.saturating_add(4);
    let question = query.get(12..q_end)?;
    let host = labels.join(".");

    let mut answers: Vec<IpAddr> = Vec::new();
    if let Some(ips) = records.get(&host) {
        for &ip in ips {
            if (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()) {
                answers.push(ip);
            }
        }
    }

    let mut resp = Vec::with_capacity(64);
    resp.push(id_hi);
    resp.push(id_lo);
    resp.extend_from_slice(&0x8180_u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    resp.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&(u16::try_from(answers.len()).unwrap_or(0)).to_be_bytes());
    resp.extend_from_slice(&0_u16.to_be_bytes());
    resp.extend_from_slice(&0_u16.to_be_bytes());
    resp.extend_from_slice(question);

    for ip in answers {
        resp.extend_from_slice(&0xC00C_u16.to_be_bytes()); // pointer to question QNAME at offset 12
        match ip {
            IpAddr::V4(v4) => {
                resp.extend_from_slice(&1_u16.to_be_bytes()); // TYPE A
                resp.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
                resp.extend_from_slice(&60_u32.to_be_bytes()); // TTL
                resp.extend_from_slice(&4_u16.to_be_bytes());
                resp.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                resp.extend_from_slice(&28_u16.to_be_bytes()); // TYPE AAAA
                resp.extend_from_slice(&1_u16.to_be_bytes()); // CLASS IN
                resp.extend_from_slice(&60_u32.to_be_bytes()); // TTL
                resp.extend_from_slice(&16_u16.to_be_bytes());
                resp.extend_from_slice(&v6.octets());
            }
        }
    }
    let _ = (encode_dns_query, decode_dns_response);
    Some(resp)
}

/// Reply mode for mock SOCKS5 `UDP ASSOCIATE`.
#[derive(Clone, Debug)]
pub enum MockSocks5UdpReplyMode {
    ActualRelayAddr,
    EmptyDomainName,
    ZeroIpv4Addr,
}

/// Observable audit log + controls for a mock SOCKS5 proxy.
#[derive(Default)]
pub struct MockSocks5Audit {
    pub auth_failures: AtomicUsize,
    pub connect_targets: Mutex<Vec<TargetEndpoint>>,
    pub udp_associate_client_addrs: Mutex<Vec<Vec<u8>>>,
    pub relayed_udp_targets: Mutex<Vec<TargetEndpoint>>,
    pub force_drop_controls: AtomicBool,
}

/// Runs a mock SOCKS5 server accepting TCP connections on `listener` and optionally
/// relaying UDP datagrams on `udp_relay` (echoing or forwarding payloads).
pub async fn run_mock_socks5_server(
    mut listener: Box<dyn TransportListener>,
    udp_relay: Option<Arc<Box<dyn TransportDatagram>>>,
    expected_auth: Option<ProxyAuth>,
    reject_all: bool,
    reply_mode: MockSocks5UdpReplyMode,
    audit: Arc<MockSocks5Audit>,
) {
    let relay_addr = udp_relay.as_ref().and_then(|u| u.local_addr().ok());
    if let (Some(udp), Some(_)) = (udp_relay.clone(), relay_addr) {
        let audit_udp = Arc::clone(&audit);
        let udp_task = Arc::clone(&udp);
        tokio::spawn(async move {
            let mut buf = [0_u8; 4096];
            while let Ok((n, src)) = udp_task.recv_from(&mut buf).await {
                if let Some(pkt) = buf.get(..n)
                    && pkt.len() >= 4
                    && pkt.get(2) == Some(&0)
                {
                    // Parse target from SOCKS5 UDP header and echo payload back wrapped in SOCKS5 header.
                    if let Some(decoded) = parse_socks5_udp_target_only(pkt) {
                        audit_udp
                            .relayed_udp_targets
                            .lock()
                            .await
                            .push(decoded.0.clone());
                        let mut reply = Vec::with_capacity(pkt.len());
                        reply.extend_from_slice(pkt);
                        let _ = udp_task
                            .send_to(&reply, &TargetEndpoint::SocketAddr(src))
                            .await;
                    }
                }
            }
        });
    }

    while let Ok((mut client, _peer)) = listener.accept().await {
        let auth = expected_auth.clone();
        let mode = reply_mode.clone();
        let audit_c = Arc::clone(&audit);
        tokio::spawn(async move {
            let mut hdr = [0_u8; 2];
            if read_exact_raw(&mut *client, &mut hdr).await.is_err() {
                return;
            }
            if hdr[0] != 0x05 {
                return;
            }
            let nmethods = usize::from(hdr[1]);
            let mut methods = vec![0_u8; nmethods];
            if read_exact_raw(&mut *client, &mut methods).await.is_err() {
                return;
            }
            if reject_all && auth.is_none() {
                let _ = write_all_raw(&mut *client, &[0x05, 0xFF]).await;
                audit_c.auth_failures.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if let Some(ref creds) = auth {
                if !methods.contains(&0x02) {
                    let _ = write_all_raw(&mut *client, &[0x05, 0xFF]).await;
                    audit_c.auth_failures.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let _ = write_all_raw(&mut *client, &[0x05, 0x02]).await;
                let mut v_ulen = [0_u8; 2];
                if read_exact_raw(&mut *client, &mut v_ulen).await.is_err() {
                    return;
                }
                let mut uname = vec![0_u8; usize::from(v_ulen[1])];
                if read_exact_raw(&mut *client, &mut uname).await.is_err() {
                    return;
                }
                let mut plen = [0_u8; 1];
                if read_exact_raw(&mut *client, &mut plen).await.is_err() {
                    return;
                }
                let mut passwd = vec![0_u8; usize::from(plen[0])];
                if read_exact_raw(&mut *client, &mut passwd).await.is_err() {
                    return;
                }
                if uname != creds.username.as_bytes() || passwd != creds.password.as_bytes() {
                    let _ = write_all_raw(&mut *client, &[0x01, 0x01]).await;
                    audit_c.auth_failures.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let _ = write_all_raw(&mut *client, &[0x01, 0x00]).await;
            } else {
                let _ = write_all_raw(&mut *client, &[0x05, 0x00]).await;
            }

            let mut req_head = [0_u8; 4];
            if read_exact_raw(&mut *client, &mut req_head).await.is_err() {
                return;
            }
            let (target, raw_addr) = match read_socks5_req_addr(&mut *client, req_head[3]).await {
                Ok(v) => v,
                Err(()) => return,
            };
            if req_head[1] == 0x01 {
                audit_c.connect_targets.lock().await.push(target);
                if reject_all {
                    let _ =
                        write_all_raw(&mut *client, &[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    return;
                }
                let _ = write_all_raw(
                    &mut *client,
                    &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90],
                )
                .await;
                // Simple echo for forwarded stream verification.
                let mut buf = [0_u8; 2048];
                while let Ok(n) = client.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if let Some(s) = buf.get(..n) {
                        let _ = write_all_raw(&mut *client, s).await;
                    }
                }
            } else if req_head[1] == 0x03 {
                audit_c
                    .udp_associate_client_addrs
                    .lock()
                    .await
                    .push(raw_addr);
                let Some(ra) = relay_addr else {
                    let _ =
                        write_all_raw(&mut *client, &[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    return;
                };
                let mut reply = vec![0x05, 0x00, 0x00];
                match mode {
                    MockSocks5UdpReplyMode::EmptyDomainName => {
                        reply.push(0x03);
                        reply.push(0x00); // ATYP=3, len=0!
                        reply.extend_from_slice(&ra.port().to_be_bytes());
                    }
                    MockSocks5UdpReplyMode::ZeroIpv4Addr => {
                        reply.push(0x01);
                        reply.extend_from_slice(&[0, 0, 0, 0]);
                        reply.extend_from_slice(&ra.port().to_be_bytes());
                    }
                    MockSocks5UdpReplyMode::ActualRelayAddr => match ra {
                        SocketAddr::V4(v4) => {
                            reply.push(0x01);
                            reply.extend_from_slice(&v4.ip().octets());
                            reply.extend_from_slice(&v4.port().to_be_bytes());
                        }
                        SocketAddr::V6(v6) => {
                            reply.push(0x04);
                            reply.extend_from_slice(&v6.ip().octets());
                            reply.extend_from_slice(&v6.port().to_be_bytes());
                        }
                    },
                }
                let _ = write_all_raw(&mut *client, &reply).await;
                if audit_c.force_drop_controls.load(Ordering::Acquire) {
                    let _ = client.shutdown().await;
                    return;
                }
                // Keep TCP control connection open until closed or forced drop.
                let mut tmp = [0_u8; 64];
                loop {
                    if audit_c.force_drop_controls.load(Ordering::Acquire) {
                        let _ = client.shutdown().await;
                        break;
                    }
                    match tokio::time::timeout(
                        std::time::Duration::from_millis(5),
                        client.read(&mut tmp),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) => break,
                        Ok(Ok(_)) | Err(_) => {}
                    }
                }
            }
        });
    }
}

async fn read_socks5_req_addr(
    stream: &mut dyn TransportStream,
    atyp: u8,
) -> Result<(TargetEndpoint, Vec<u8>), ()> {
    let mut raw = vec![atyp];
    match atyp {
        0x01 => {
            let mut buf = [0_u8; 6];
            read_exact_raw(stream, &mut buf).await.map_err(|_| ())?;
            raw.extend_from_slice(&buf);
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((
                TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V4(ip), port)),
                raw,
            ))
        }
        0x04 => {
            let mut buf = [0_u8; 18];
            read_exact_raw(stream, &mut buf).await.map_err(|_| ())?;
            raw.extend_from_slice(&buf);
            let mut ip_bytes = [0_u8; 16];
            if let Some(s) = buf.get(..16) {
                ip_bytes.copy_from_slice(s);
            }
            let ip = Ipv6Addr::from(ip_bytes);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((
                TargetEndpoint::SocketAddr(SocketAddr::new(IpAddr::V6(ip), port)),
                raw,
            ))
        }
        0x03 => {
            let mut len = [0_u8; 1];
            read_exact_raw(stream, &mut len).await.map_err(|_| ())?;
            raw.push(len[0]);
            let mut dom = vec![0_u8; usize::from(len[0])];
            read_exact_raw(stream, &mut dom).await.map_err(|_| ())?;
            raw.extend_from_slice(&dom);
            let mut pbuf = [0_u8; 2];
            read_exact_raw(stream, &mut pbuf).await.map_err(|_| ())?;
            raw.extend_from_slice(&pbuf);
            let host = String::from_utf8_lossy(&dom).into_owned();
            let port = u16::from_be_bytes(pbuf);
            Ok((TargetEndpoint::HostPort { host, port }, raw))
        }
        _ => Err(()),
    }
}

fn parse_socks5_udp_target_only(pkt: &[u8]) -> Option<(TargetEndpoint, usize)> {
    let atyp = *pkt.get(3)?;
    match atyp {
        0x01 => {
            let a: [u8; 4] = pkt.get(4..8)?.try_into().ok()?;
            let p: [u8; 2] = pkt.get(8..10)?.try_into().ok()?;
            Some((
                TargetEndpoint::SocketAddr(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(a)),
                    u16::from_be_bytes(p),
                )),
                10,
            ))
        }
        0x04 => {
            let a: [u8; 16] = pkt.get(4..20)?.try_into().ok()?;
            let p: [u8; 2] = pkt.get(20..22)?.try_into().ok()?;
            Some((
                TargetEndpoint::SocketAddr(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(a)),
                    u16::from_be_bytes(p),
                )),
                22,
            ))
        }
        0x03 => {
            let dlen = usize::from(*pkt.get(4)?);
            let dend = 5_usize.checked_add(dlen)?;
            let pend = dend.checked_add(2)?;
            let dom = core::str::from_utf8(pkt.get(5..dend)?).ok()?.to_owned();
            let p: [u8; 2] = pkt.get(dend..pend)?.try_into().ok()?;
            Some((
                TargetEndpoint::HostPort {
                    host: dom,
                    port: u16::from_be_bytes(p),
                },
                pend,
            ))
        }
        _ => None,
    }
}

/// Runs a mock Bound DoT (`RFC 7858`) TLS server over `listener`.
pub async fn run_mock_dot_server(
    mut listener: Box<dyn TransportListener>,
    server_cfg: Arc<ServerConfig>,
    records: BTreeMap<String, Vec<IpAddr>>,
) {
    while let Ok((stream, _)) = listener.accept().await {
        let cfg = Arc::clone(&server_cfg);
        let recs = records.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = RustlsServerStream::accept(stream, cfg).await else {
                return;
            };
            let mut app = Vec::new();
            while app.len() < 4 {
                let prev = app.len();
                if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev {
                    return;
                }
            }
            let len_arr: [u8; 2] = match app.get(..2).and_then(|s| s.try_into().ok()) {
                Some(a) => a,
                None => return,
            };
            let qlen = usize::from(u16::from_be_bytes(len_arr));
            while app.len() < qlen.saturating_add(2) {
                let prev = app.len();
                if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev {
                    return;
                }
            }
            let Some(q) = app.get(2..qlen.saturating_add(2)) else {
                return;
            };
            if let Some(ans) = build_dns_answer_for_query(q, &recs) {
                let alen = u16::try_from(ans.len()).unwrap_or(0);
                let mut framed = Vec::with_capacity(ans.len().saturating_add(2));
                framed.extend_from_slice(&alen.to_be_bytes());
                framed.extend_from_slice(&ans);
                let _ = tls.write_all_app(&framed).await;
            }
        });
    }
}

/// Runs a mock Bound DoH (`RFC 8484`) HTTPS server over `listener`.
pub async fn run_mock_doh_server(
    mut listener: Box<dyn TransportListener>,
    server_cfg: Arc<ServerConfig>,
    records: BTreeMap<String, Vec<IpAddr>>,
) {
    while let Ok((stream, _)) = listener.accept().await {
        let cfg = Arc::clone(&server_cfg);
        let recs = records.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = RustlsServerStream::accept(stream, cfg).await else {
                return;
            };
            let mut app = Vec::new();
            loop {
                let prev = app.len();
                if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev {
                    return;
                }
                if let Some(hdr_end) = app.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(app.get(..hdr_end).unwrap_or(&[]));
                    let content_len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let body_start = hdr_end.saturating_add(4);
                    while app.len() < body_start.saturating_add(content_len) {
                        let prev_b = app.len();
                        if tls.read_all_app_bytes(&mut app).await.is_err() || app.len() == prev_b {
                            return;
                        }
                    }
                    let req_end = body_start.saturating_add(content_len);
                    let q = app.get(body_start..req_end).unwrap_or(&[]);
                    if let Some(ans) = build_dns_answer_for_query(q, &recs) {
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            ans.len()
                        );
                        let mut resp = resp_hdr.into_bytes();
                        resp.extend_from_slice(&ans);
                        if tls.write_all_app(&resp).await.is_err() {
                            return;
                        }
                    } else {
                        return;
                    }
                    drop(app.drain(..req_end));
                }
            }
        });
    }
}
