//! Async control-plane HTTP/1.1 + WebSocket client over Local IPC (`0600` UDS /
//! Owner-DACL Named Pipe) or SPKI-pinned LAN HTTPS (`bt-api`).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_net::{NetTransport, RustlsTransportStream, StrictTlsConfig, TargetEndpoint};
use bt_sys::ipc::{LocalIpcEndpoint, LocalIpcStream};

use crate::RbacScope;
use crate::auth::{IssuedCredential, QrPairingTicket, TokenMetadata};
use crate::error::ControlError;
use crate::http::{
    AddTorrentRequest, AddTorrentResponse, LoginRequest, MintTokenRequest, OrphanScanRequest,
    OrphanSweepRequest, PairExchangeRequest, StatusResponse, TorrentFilesResponse,
    TorrentOptionsRequest, TorrentTrackersResponse, TrackerPoliciesPutRequest,
    TrackerPoliciesResponse, TrackerSummaryResponse, UpdateConfigPatch, UpdateDownloadReport,
    UpdateDownloadRequest, UpdateStatusSnapshot,
};
use crate::stream_io::{StreamIo, TransportStreamIo};
use crate::sync::{DeltaSyncPacket, PaginatedTorrentsResponse, TorrentView};
use crate::ws::{
    WsFrame, WsOpcode, compute_websocket_accept, encode_ws_frame, try_decode_ws_frame,
};

/// Raw HTTP response returned by [`ControlClient::raw_request`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Decodes JSON payload or maps HTTP error status into [`ControlError`].
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, ControlError> {
        if self.status >= 400 {
            let text = String::from_utf8_lossy(&self.body);
            return Err(ControlError::BadRequest(format!(
                "HTTP {}: {text}",
                self.status
            )));
        }
        serde_json::from_slice(&self.body)
            .map_err(|e| ControlError::Internal(format!("response JSON decode failed: {e}")))
    }

    /// Extracts the raw cookie value (`bt_session=<val>`) from `Set-Cookie` headers, if any.
    #[must_use]
    pub fn session_cookie_value(&self) -> Option<&str> {
        for raw in &self.set_cookies {
            if let Some(first_kv) = raw.split(';').next()
                && let Some((k, v)) = first_kv.trim().split_once('=')
                && k.trim() == "bt_session"
            {
                return Some(v.trim());
            }
        }
        None
    }
}

/// Active client-side WebSocket stream connected to `/api/v1/ws`.
pub struct WsClientStream {
    io: Box<dyn StreamIo>,
    buf: Vec<u8>,
}

impl WsClientStream {
    /// Reads the next decoded WebSocket frame (automatically handling server Ping -> Pong).
    pub async fn next_frame(&mut self) -> Result<Option<WsFrame>, ControlError> {
        let mut tmp = [0_u8; 8192];
        loop {
            if let Some((frame, consumed)) = try_decode_ws_frame(&self.buf, false)? {
                self.buf.drain(..consumed);
                if frame.opcode == WsOpcode::Ping {
                    let pong = encode_ws_frame(WsOpcode::Pong, &frame.payload, Some([1, 2, 3, 4]));
                    self.io
                        .write_all_bytes(&pong)
                        .await
                        .map_err(|e| ControlError::Internal(e.to_string()))?;
                    let _ = self.io.flush_stream().await;
                    continue;
                }
                if frame.opcode == WsOpcode::Close {
                    return Ok(None);
                }
                return Ok(Some(frame));
            }
            let n = self
                .io
                .read_bytes(&mut tmp)
                .await
                .map_err(|e| ControlError::Internal(e.to_string()))?;
            if n == 0 {
                return Ok(None);
            }
            if let Some(s) = tmp.get(..n) {
                self.buf.extend_from_slice(s);
            }
        }
    }

    /// Reads and parses the next JSON [`DeltaSyncPacket`].
    pub async fn next_delta_packet(&mut self) -> Result<Option<DeltaSyncPacket>, ControlError> {
        while let Some(frame) = self.next_frame().await? {
            if frame.opcode == WsOpcode::Text {
                let pkt: DeltaSyncPacket = serde_json::from_slice(&frame.payload).map_err(|e| {
                    ControlError::Internal(format!("WS DeltaSyncPacket decode error: {e}"))
                })?;
                return Ok(Some(pkt));
            }
        }
        Ok(None)
    }

    /// Reads the next logical [`DeltaSyncPacket`], automatically reassembling multi-chunk
    /// 10k-torrent snapshots (`chunk_index` / `chunk_total`) into one combined packet.
    pub async fn next_reassembled_delta_packet(
        &mut self,
    ) -> Result<Option<DeltaSyncPacket>, ControlError> {
        let Some(mut first) = self.next_delta_packet().await? else {
            return Ok(None);
        };
        let total = first.chunk_total.unwrap_or(1);
        if total <= 1 {
            return Ok(Some(first));
        }
        let target_rid = first.frame.rid;
        let mut received = 1_u32;
        while received < total {
            let Some(next) = self.next_delta_packet().await? else {
                return Err(ControlError::Internal(
                    "WS closed mid-chunked DeltaSyncPacket".to_owned(),
                ));
            };
            if next.frame.rid != target_rid {
                return Err(ControlError::Internal(
                    "WS chunked DeltaSyncPacket rid mismatch".to_owned(),
                ));
            }
            first.torrents.extend(next.torrents);
            first.patches.extend(next.patches);
            first.server_stats = next.server_stats;
            received = received.saturating_add(1);
        }
        first.chunk_index = None;
        first.chunk_total = None;
        Ok(Some(first))
    }

    /// Requests delta catchup from `since_rid` over an existing WebSocket connection.
    pub async fn request_since_rid(&mut self, since_rid: u64) -> Result<(), ControlError> {
        let payload = format!("{{\"since_rid\":{since_rid}}}");
        let mut mask = [0_u8; 4];
        crate::error::fill_random_bytes(&mut mask)?;
        let pkt = encode_ws_frame(WsOpcode::Text, payload.as_bytes(), Some(mask));
        self.io
            .write_all_bytes(&pkt)
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?;
        self.io
            .flush_stream()
            .await
            .map_err(|e| ControlError::Internal(e.to_string()))?;
        Ok(())
    }
}

#[derive(Clone)]
enum ClientConnector {
    LocalIpc(LocalIpcEndpoint),
    Tls {
        transport: std::sync::Arc<dyn NetTransport>,
        endpoint: TargetEndpoint,
        server_name: String,
        tls: StrictTlsConfig,
    },
}

/// Typed & low-level control-plane client supporting both zero-TCP Local IPC
/// and SPKI-pinned LAN HTTPS.
#[derive(Clone)]
pub struct ControlClient {
    connector: ClientConnector,
    default_host: String,
    bearer_token: Option<String>,
    session_cookie: Option<String>,
    origin_header: Option<String>,
}

impl ControlClient {
    /// Connects client requests to an owner-only Local IPC endpoint (`0600` UDS / Windows Pipe).
    #[must_use]
    pub fn for_local_ipc(endpoint: LocalIpcEndpoint) -> Self {
        Self {
            connector: ClientConnector::LocalIpc(endpoint),
            default_host: "localhost".to_owned(),
            bearer_token: None,
            session_cookie: None,
            origin_header: None,
        }
    }

    /// Connects client requests over SPKI-pinned TLS through `bt_net::NetTransport`.
    #[must_use]
    pub fn for_lan_https(
        transport: std::sync::Arc<dyn NetTransport>,
        addr: SocketAddr,
        server_name: impl Into<String>,
        tls: StrictTlsConfig,
    ) -> Self {
        let authority = match addr.ip() {
            std::net::IpAddr::V4(v4) => format!("{v4}:{}", addr.port()),
            std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", addr.port()),
        };
        Self::for_lan_https_target(
            transport,
            TargetEndpoint::SocketAddr(addr),
            authority,
            server_name,
            tls,
        )
    }

    /// Connects client requests over SPKI-pinned TLS to an arbitrary [`TargetEndpoint`]
    /// (`SocketAddr` or `HostPort`) strictly inside `bt_net::NetTransport`.
    #[must_use]
    pub fn for_lan_https_target(
        transport: std::sync::Arc<dyn NetTransport>,
        endpoint: TargetEndpoint,
        authority: impl Into<String>,
        server_name: impl Into<String>,
        tls: StrictTlsConfig,
    ) -> Self {
        let authority_str = authority.into();
        Self {
            connector: ClientConnector::Tls {
                transport,
                endpoint,
                server_name: server_name.into(),
                tls,
            },
            default_host: authority_str.clone(),
            bearer_token: None,
            session_cookie: None,
            origin_header: Some(format!("https://{authority_str}")),
        }
    }

    /// Attaches a `Bearer` token to subsequent requests.
    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Attaches a `bt_session` cookie (and matching default `Origin`) to subsequent requests.
    #[must_use]
    pub fn with_session_cookie(mut self, cookie: impl Into<String>) -> Self {
        self.session_cookie = Some(cookie.into());
        self
    }

    /// Overrides the `Host` header (useful for negative DNS-rebinding security tests).
    #[must_use]
    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        self.default_host = host.into();
        self
    }

    /// Overrides or clears the `Origin` header (useful for CSRF testing).
    #[must_use]
    pub fn with_origin_header(mut self, origin: Option<String>) -> Self {
        self.origin_header = origin;
        self
    }

    async fn open_stream(&self) -> Result<Box<dyn StreamIo>, ControlError> {
        match &self.connector {
            ClientConnector::LocalIpc(ep) => {
                let s = LocalIpcStream::connect(ep).await?;
                Ok(Box::new(s))
            }
            ClientConnector::Tls {
                transport,
                endpoint,
                server_name,
                tls,
            } => {
                let tcp = transport.connect_tcp(endpoint.clone()).await?;
                let tls_stream = RustlsTransportStream::connect(tcp, tls, server_name).await?;
                Ok(Box::new(TransportStreamIo(tls_stream)))
            }
        }
    }

    /// Sends a single HTTP/1.1 request and reads the full response cleanly.
    pub async fn raw_request(
        &self,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, ControlError> {
        let clean_method = validate_http_method(method)?;
        let clean_target = sanitize_and_validate_http_target(target)?;
        validate_header_value("Host", &self.default_host)?;
        if let Some(ref tok) = self.bearer_token {
            validate_header_value("Authorization", tok)?;
        }
        if let Some(ref c) = self.session_cookie {
            validate_header_value("Cookie", c)?;
        }
        if let Some(ref org) = self.origin_header {
            validate_header_value("Origin", org)?;
        }
        for (k, v) in extra_headers {
            validate_header_name(k)?;
            validate_header_value(k, v)?;
        }

        let mut stream = self.open_stream().await?;
        let has_custom = |name: &str| {
            extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name))
        };

        let body_bytes = body.unwrap_or(&[]);
        let mut req = format!("{clean_method} {clean_target} HTTP/1.1\r\n");
        if !has_custom("host") {
            req.push_str(&format!("Host: {}\r\n", self.default_host));
        }
        if !has_custom("connection") {
            req.push_str("Connection: close\r\n");
        }
        if !has_custom("authorization")
            && let Some(ref tok) = self.bearer_token
        {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if !has_custom("cookie")
            && let Some(ref c) = self.session_cookie
        {
            req.push_str(&format!("Cookie: bt_session={c}\r\n"));
        }
        if !has_custom("origin")
            && let Some(ref org) = self.origin_header
        {
            req.push_str(&format!("Origin: {org}\r\n"));
        }
        if !body_bytes.is_empty() && !has_custom("content-type") {
            req.push_str("Content-Type: application/json\r\n");
        }
        if (!body_bytes.is_empty() || matches!(method, "POST" | "PUT" | "PATCH"))
            && !has_custom("content-length")
        {
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        let mut wire = req.into_bytes();
        wire.extend_from_slice(body_bytes);
        stream
            .write_all_bytes(&wire)
            .await
            .map_err(|e| ControlError::Internal(format!("client write error: {e}")))?;
        stream
            .flush_stream()
            .await
            .map_err(|e| ControlError::Internal(format!("client flush error: {e}")))?;

        read_http_response(&mut *stream).await
    }

    /// Sends a JSON request (`POST`/`PUT`/etc.) and returns [`HttpResponse`].
    pub async fn request_json<B: serde::Serialize>(
        &self,
        method: &str,
        target: &str,
        body: &B,
    ) -> Result<HttpResponse, ControlError> {
        let json = serde_json::to_vec(body)
            .map_err(|e| ControlError::Internal(format!("request JSON encode failed: {e}")))?;
        self.raw_request(
            method,
            target,
            &[("Content-Type", "application/json")],
            Some(&json),
        )
        .await
    }

    /// Opens an authenticated RFC 6455 WebSocket connection on `/api/v1/ws`.
    pub async fn connect_ws(&self, since_rid: Option<u64>) -> Result<WsClientStream, ControlError> {
        validate_header_value("Host", &self.default_host)?;
        if let Some(ref tok) = self.bearer_token {
            validate_header_value("Authorization", tok)?;
        }
        if let Some(ref c) = self.session_cookie {
            validate_header_value("Cookie", c)?;
        }
        if let Some(ref org) = self.origin_header {
            validate_header_value("Origin", org)?;
        }
        let mut stream = self.open_stream().await?;
        let mut nonce = [0_u8; 16];
        crate::error::fill_random_bytes(&mut nonce)?;
        let key_b64 = STANDARD.encode(nonce);
        let expected_accept = compute_websocket_accept(&key_b64);

        let target = match since_rid {
            Some(rid) => format!("/api/v1/ws?since_rid={rid}"),
            None => "/api/v1/ws".to_owned(),
        };
        let mut req = format!(
            "GET {target} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key_b64}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            self.default_host
        );
        if let Some(ref tok) = self.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if let Some(ref c) = self.session_cookie {
            req.push_str(&format!("Cookie: bt_session={c}\r\n"));
        }
        if let Some(ref org) = self.origin_header {
            req.push_str(&format!("Origin: {org}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all_bytes(req.as_bytes())
            .await
            .map_err(|e| ControlError::Internal(format!("WS handshake write failed: {e}")))?;
        stream
            .flush_stream()
            .await
            .map_err(|e| ControlError::Internal(format!("WS handshake flush failed: {e}")))?;

        let (resp_headers, leftover) = read_http_head_only(&mut *stream).await?;
        if resp_headers.status != 101 {
            return Err(ControlError::BadRequest(format!(
                "WS upgrade failed with HTTP {}",
                resp_headers.status
            )));
        }
        if resp_headers
            .headers
            .get("sec-websocket-accept")
            .map(String::as_str)
            != Some(expected_accept.as_str())
        {
            return Err(ControlError::Internal(
                "invalid Sec-WebSocket-Accept digest from server".to_owned(),
            ));
        }

        Ok(WsClientStream {
            io: stream,
            buf: leftover,
        })
    }

    /// Exchanges a single-use 120s QR pairing code via `POST /pair`.
    pub async fn redeem_pair_code(
        &self,
        code: &str,
        ttl_ms: Option<u64>,
    ) -> Result<IssuedCredential, ControlError> {
        let resp = self
            .request_json(
                "POST",
                "/pair",
                &PairExchangeRequest {
                    code: code.to_owned(),
                    ttl_ms,
                },
            )
            .await?;
        resp.json()
    }

    /// Logs in with Argon2id password via `POST /api/v1/auth/login`.
    pub async fn login_password(
        &self,
        password: &str,
        ttl_ms: Option<u64>,
    ) -> Result<IssuedCredential, ControlError> {
        let resp = self
            .request_json(
                "POST",
                "/api/v1/auth/login",
                &LoginRequest {
                    password: password.to_owned(),
                    ttl_ms,
                },
            )
            .await?;
        resp.json()
    }

    /// Mints a new QR pairing ticket (`Admin` only).
    pub async fn create_pair_qr(
        &self,
        scope: Option<RbacScope>,
    ) -> Result<QrPairingTicket, ControlError> {
        let resp = self
            .request_json(
                "POST",
                "/api/v1/auth/pair-qr",
                &crate::http::CreatePairQrRequest { scope },
            )
            .await?;
        resp.json()
    }

    /// Mints a scoped token (`Admin` only).
    pub async fn mint_token(
        &self,
        scope: RbacScope,
        ttl_ms: Option<u64>,
        is_cookie_session: bool,
    ) -> Result<IssuedCredential, ControlError> {
        let resp = self
            .request_json(
                "POST",
                "/api/v1/auth/tokens",
                &MintTokenRequest {
                    scope,
                    ttl_ms,
                    is_cookie_session,
                },
            )
            .await?;
        resp.json()
    }

    /// Lists non-secret token metadata (`Admin` only).
    pub async fn list_tokens(&self) -> Result<Vec<TokenMetadata>, ControlError> {
        self.raw_request("GET", "/api/v1/auth/tokens", &[], None)
            .await?
            .json()
    }

    /// Fetches `GET /api/v1/status`.
    pub async fn status(&self) -> Result<StatusResponse, ControlError> {
        self.raw_request("GET", "/api/v1/status", &[], None)
            .await?
            .json()
    }

    /// Fetches paginated torrent list (`GET /api/v1/torrents`).
    pub async fn list_torrents(
        &self,
        query_string: &str,
    ) -> Result<PaginatedTorrentsResponse, ControlError> {
        let target = if query_string.is_empty() {
            "/api/v1/torrents".to_owned()
        } else {
            format!("/api/v1/torrents?{query_string}")
        };
        self.raw_request("GET", &target, &[], None).await?.json()
    }

    /// Fetches single torrent snapshot (`GET /api/v1/torrents/{id}`).
    pub async fn get_torrent(&self, id: u64) -> Result<TorrentView, ControlError> {
        self.raw_request("GET", &format!("/api/v1/torrents/{id}"), &[], None)
            .await?
            .json()
    }

    /// Fetches stream geometry & files for `id` (`GET /api/v1/torrents/{id}/files`).
    pub async fn torrent_files(&self, id: u64) -> Result<TorrentFilesResponse, ControlError> {
        self.raw_request("GET", &format!("/api/v1/torrents/{id}/files"), &[], None)
            .await?
            .json()
    }

    /// Adds a magnet or `.torrent` (`POST /api/v1/torrents`).
    pub async fn add_torrent(
        &self,
        req: &AddTorrentRequest,
    ) -> Result<AddTorrentResponse, ControlError> {
        self.request_json("POST", "/api/v1/torrents", req)
            .await?
            .json()
    }

    /// Imports a torrent with migrated fastresume metadata (`POST /api/v1/torrents/import`).
    pub async fn import_torrent(
        &self,
        req: &crate::ImportTorrentRequest,
    ) -> Result<crate::ImportTorrentResponse, ControlError> {
        self.request_json("POST", "/api/v1/torrents/import", req)
            .await?
            .json()
    }

    /// Creates a deterministic v1/v2/hybrid `.torrent` (`POST /api/v1/torrents/create`).
    pub async fn create_torrent(
        &self,
        req: &crate::CreateTorrentRequest,
    ) -> Result<crate::CreateTorrentResponse, ControlError> {
        self.request_json("POST", "/api/v1/torrents/create", req)
            .await?
            .json()
    }

    /// Pauses torrent `id`.
    pub async fn pause_torrent(&self, id: u64) -> Result<(), ControlError> {
        let resp = self
            .raw_request(
                "POST",
                &format!("/api/v1/torrents/{id}/pause"),
                &[],
                Some(b"{}"),
            )
            .await?;
        let _: serde_json::Value = resp.json()?;
        Ok(())
    }

    /// Resumes torrent `id`.
    pub async fn resume_torrent(&self, id: u64) -> Result<(), ControlError> {
        let resp = self
            .raw_request(
                "POST",
                &format!("/api/v1/torrents/{id}/resume"),
                &[],
                Some(b"{}"),
            )
            .await?;
        let _: serde_json::Value = resp.json()?;
        Ok(())
    }

    /// Rechecks torrent `id`.
    pub async fn recheck_torrent(&self, id: u64) -> Result<(), ControlError> {
        let resp = self
            .raw_request(
                "POST",
                &format!("/api/v1/torrents/{id}/recheck"),
                &[],
                Some(b"{}"),
            )
            .await?;
        let _: serde_json::Value = resp.json()?;
        Ok(())
    }

    /// Sets sequential mode on torrent `id`.
    pub async fn set_sequential(&self, id: u64, sequential: bool) -> Result<(), ControlError> {
        let resp = self
            .request_json(
                "POST",
                &format!("/api/v1/torrents/{id}/options"),
                &TorrentOptionsRequest {
                    sequential: Some(sequential),
                },
            )
            .await?;
        let _: serde_json::Value = resp.json()?;
        Ok(())
    }

    /// Removes torrent `id` (optionally deleting downloaded files when permitted).
    pub async fn remove_torrent(&self, id: u64, delete_files: bool) -> Result<(), ControlError> {
        let _ = self
            .remove_torrent_with_mode(id, delete_files, None)
            .await?;
        Ok(())
    }

    /// Removes torrent `id` with an optional cluster delete mode.
    pub async fn remove_torrent_with_mode(
        &self,
        id: u64,
        delete_files: bool,
        delete_mode: Option<bt_core::ClusterDeleteMode>,
    ) -> Result<crate::http::RemoveTorrentResponse, ControlError> {
        let mode_qs = delete_mode
            .map(|m| format!("&delete_mode={}", m.as_query_str()))
            .unwrap_or_default();
        let target = format!("/api/v1/torrents/{id}?delete_files={delete_files}{mode_qs}");
        self.raw_request("DELETE", &target, &[], None).await?.json()
    }

    /// Inspects linked sibling cluster metadata for torrent `id`.
    pub async fn torrent_cluster(
        &self,
        id: u64,
    ) -> Result<bt_core::TorrentClusterView, ControlError> {
        self.raw_request("GET", &format!("/api/v1/torrents/{id}/cluster"), &[], None)
            .await?
            .json()
    }

    /// Relocates torrent `id`'s cluster under `dest` while preserving hardlinks.
    pub async fn relocate_torrent_cluster(
        &self,
        id: u64,
        req: &crate::http::ClusterRelocateRequest,
    ) -> Result<crate::http::ClusterRelocateResponse, ControlError> {
        self.request_json(
            "POST",
            &format!("/api/v1/torrents/{id}/cluster/relocate"),
            req,
        )
        .await?
        .json()
    }

    /// Updates category, tags, and/or Auto-TMM metadata (`POST /api/v1/torrents/{id}/metadata`).
    pub async fn set_torrent_metadata(
        &self,
        id: u64,
        update: &bt_core::TorrentMetadataUpdate,
    ) -> Result<serde_json::Value, ControlError> {
        self.request_json("POST", &format!("/api/v1/torrents/{id}/metadata"), update)
            .await?
            .json()
    }

    /// Lists redacted per-tracker statuses for torrent `id` (`GET /api/v1/torrents/{id}/trackers`).
    pub async fn torrent_trackers(&self, id: u64) -> Result<TorrentTrackersResponse, ControlError> {
        let resp = self
            .raw_request("GET", &format!("/api/v1/torrents/{id}/trackers"), &[], None)
            .await?;
        resp.json()
    }

    /// Lists per-domain tracker summary rollups (`GET /api/v1/trackers/summary`).
    pub async fn tracker_summary(&self) -> Result<TrackerSummaryResponse, ControlError> {
        let resp = self
            .raw_request("GET", "/api/v1/trackers/summary", &[], None)
            .await?;
        resp.json()
    }

    /// Runs a batch tracker/passkey edit (or dry-run preview) (`POST /api/v1/trackers/batch-edit`).
    pub async fn batch_edit_trackers(
        &self,
        req: &bt_core::TrackerBatchEditRequest,
    ) -> Result<bt_core::TrackerBatchEditReport, ControlError> {
        self.request_json("POST", "/api/v1/trackers/batch-edit", req)
            .await?
            .json()
    }

    /// Lists configured per-tracker-domain policies (`GET /api/v1/trackers/policies`).
    pub async fn list_tracker_policies(&self) -> Result<TrackerPoliciesResponse, ControlError> {
        let resp = self
            .raw_request("GET", "/api/v1/trackers/policies", &[], None)
            .await?;
        resp.json()
    }

    /// Replaces per-tracker-domain policies (`PUT /api/v1/trackers/policies`).
    pub async fn set_tracker_policies(
        &self,
        req: &TrackerPoliciesPutRequest,
    ) -> Result<TrackerPoliciesResponse, ControlError> {
        self.request_json("PUT", "/api/v1/trackers/policies", req)
            .await?
            .json()
    }

    /// Reads current lifecycle configuration and state (`GET /api/v1/automation/lifecycle`).
    pub async fn get_lifecycle_status(
        &self,
    ) -> Result<bt_core::LifecycleStatusSnapshot, ControlError> {
        self.raw_request("GET", "/api/v1/automation/lifecycle", &[], None)
            .await?
            .json()
    }

    /// Validates, applies, and persists lifecycle rules (`PUT /api/v1/automation/lifecycle`).
    pub async fn set_lifecycle_config(
        &self,
        cfg: &bt_core::LifecycleConfig,
    ) -> Result<bt_core::LifecycleStatusSnapshot, ControlError> {
        self.request_json("PUT", "/api/v1/automation/lifecycle", cfg)
            .await?
            .json()
    }

    /// Runs a dry-run confined orphan scan (`POST /api/v1/automation/orphans/scan`).
    pub async fn scan_orphans(
        &self,
        req: &OrphanScanRequest,
    ) -> Result<bt_core::OrphanScanReport, ControlError> {
        self.request_json("POST", "/api/v1/automation/orphans/scan", req)
            .await?
            .json()
    }

    /// Executes a token-confirmed orphan sweep (`POST /api/v1/automation/orphans/sweep`).
    pub async fn sweep_orphans(
        &self,
        req: &OrphanSweepRequest,
    ) -> Result<bt_core::OrphanSweepReport, ControlError> {
        self.request_json("POST", "/api/v1/automation/orphans/sweep", req)
            .await?
            .json()
    }

    /// Reads update configuration, install environment, and latest check status (`GET /api/v1/system/updates`).
    pub async fn get_update_status(&self) -> Result<UpdateStatusSnapshot, ControlError> {
        self.raw_request("GET", "/api/v1/system/updates", &[], None)
            .await?
            .json()
    }

    /// Updates opt-in release check configuration (`PUT /api/v1/system/updates/config`).
    pub async fn set_update_config(
        &self,
        patch: &UpdateConfigPatch,
    ) -> Result<UpdateStatusSnapshot, ControlError> {
        self.request_json("PUT", "/api/v1/system/updates/config", patch)
            .await?
            .json()
    }

    /// Runs an explicit verified release manifest check (`POST /api/v1/system/updates/check`).
    pub async fn check_for_updates(&self) -> Result<UpdateStatusSnapshot, ControlError> {
        self.raw_request("POST", "/api/v1/system/updates/check", &[], Some(b"{}"))
            .await?
            .json()
    }

    /// Downloads and verifies the matching release artifact (`POST /api/v1/system/updates/download`).
    pub async fn download_update(
        &self,
        req: &UpdateDownloadRequest,
    ) -> Result<UpdateDownloadReport, ControlError> {
        self.request_json("POST", "/api/v1/system/updates/download", req)
            .await?
            .json()
    }

    /// Triggers daemon shutdown (`Admin` only).
    pub async fn shutdown_daemon(&self) -> Result<(), ControlError> {
        let resp = self
            .raw_request("POST", "/api/v1/admin/shutdown", &[], Some(b"{}"))
            .await?;
        let _: serde_json::Value = resp.json()?;
        Ok(())
    }
}

struct ParsedResponseHead {
    status: u16,
    headers: BTreeMap<String, String>,
    set_cookies: Vec<String>,
}

async fn read_http_head_only(
    stream: &mut dyn StreamIo,
) -> Result<(HttpResponse, Vec<u8>), ControlError> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32 * 1024 {
            return Err(ControlError::PayloadTooLarge);
        }
        let n = stream
            .read_bytes(&mut tmp)
            .await
            .map_err(|e| ControlError::Internal(format!("HTTP head read error: {e}")))?;
        if n == 0 {
            return Err(ControlError::BadRequest(
                "EOF before HTTP response head".to_owned(),
            ));
        }
        if let Some(s) = tmp.get(..n) {
            buf.extend_from_slice(s);
        }
    };
    let head_str = core::str::from_utf8(buf.get(..head_end).unwrap_or(&[]))
        .map_err(|_| ControlError::Internal("non-UTF8 HTTP response".to_owned()))?;
    let head = parse_response_headers(head_str)?;
    let leftover = buf.split_off(head_end.saturating_add(4));
    Ok((
        HttpResponse {
            status: head.status,
            headers: head.headers,
            set_cookies: head.set_cookies,
            body: Vec::new(),
        },
        leftover,
    ))
}

async fn read_http_response(stream: &mut dyn StreamIo) -> Result<HttpResponse, ControlError> {
    let (mut resp, mut buf) = read_http_head_only(stream).await?;
    let mut tmp = [0_u8; 16 * 1024];
    if let Some(cl_str) = resp.headers.get("content-length") {
        let cl: usize = cl_str
            .parse()
            .map_err(|_| ControlError::Internal("invalid Content-Length in response".to_owned()))?;
        while buf.len() < cl {
            let n = stream
                .read_bytes(&mut tmp)
                .await
                .map_err(|e| ControlError::Internal(format!("HTTP body read error: {e}")))?;
            if n == 0 {
                return Err(ControlError::Internal(
                    "unexpected EOF reading HTTP response body".to_owned(),
                ));
            }
            if let Some(s) = tmp.get(..n) {
                buf.extend_from_slice(s);
            }
        }
        buf.truncate(cl);
    } else {
        loop {
            let n = stream
                .read_bytes(&mut tmp)
                .await
                .map_err(|e| ControlError::Internal(format!("HTTP EOF read error: {e}")))?;
            if n == 0 {
                break;
            }
            if let Some(s) = tmp.get(..n) {
                buf.extend_from_slice(s);
            }
        }
    }
    resp.body = buf;
    Ok(resp)
}

fn parse_response_headers(head: &str) -> Result<ParsedResponseHead, ControlError> {
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ControlError::Internal("missing HTTP status line".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ControlError::Internal("invalid HTTP status code".to_owned()))?;

    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_owned();
            if kl == "set-cookie" {
                set_cookies.push(vt.clone());
            }
            headers.insert(kl, vt);
        }
    }
    Ok(ParsedResponseHead {
        status,
        headers,
        set_cookies,
    })
}

fn validate_http_method(method: &str) -> Result<&str, ControlError> {
    if method.is_empty()
        || !method.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(ControlError::BadRequest(
            "invalid HTTP method token".to_owned(),
        ));
    }
    Ok(method)
}

fn sanitize_and_validate_http_target(target: &str) -> Result<&str, ControlError> {
    if target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(ControlError::BadRequest(
            "HTTP request target contains forbidden control or space bytes".to_owned(),
        ));
    }
    let clean = target.split('#').next().unwrap_or("");
    if clean.is_empty() || !clean.starts_with('/') {
        return Err(ControlError::BadRequest(
            "HTTP request target must start with '/'".to_owned(),
        ));
    }
    Ok(clean)
}

fn validate_header_name(name: &str) -> Result<(), ControlError> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b':') {
        return Err(ControlError::BadRequest(
            "invalid HTTP header name".to_owned(),
        ));
    }
    Ok(())
}

fn validate_header_value(name: &str, val: &str) -> Result<(), ControlError> {
    if val
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7F)
    {
        return Err(ControlError::BadRequest(format!(
            "HTTP header '{name}' contains forbidden control characters"
        )));
    }
    Ok(())
}
