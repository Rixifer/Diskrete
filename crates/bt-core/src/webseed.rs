//! BEP 19 HTTP(S) Web Seed client strictly routed through `bt-net::NetTransport`
//! with strict HTTPS/same-origin/overlay/magnet defaults, SSRF, IDNA,
//! redirect credential-stripping, `206` `Content-Range` validation, pooled keep-alive,
//! incremental O(N) HTTP decoding, bounded timeouts, and BEP 47 / BEP 52 virtual `.pad` synthesis.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bt_metainfo::{PieceSpan, TorrentMetainfo};
use bt_net::http::{
    HttpConnectionPool, HttpPoolKey, RawHttpResponse, read_http_response_incremental,
    validate_http_header, validate_http_request_target,
};
use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, NetError, NetTransport, PrivacyPolicy,
    RustlsTransportStream, StrictTlsConfig, TargetEndpoint, TransportStream,
    compartment_identity_tag, effective_user_agent,
};
use bt_tracker::{
    ParsedTrackerUrl, SsrfPolicy, TrackerError, TrackerScheme, TrackerUrlPolicy,
    check_no_idna_punycode, parse_tracker_url_basic, percent_encode_str, validate_redirect_url,
    validate_ssrf_host_and_path, validate_ssrf_ip,
};

use crate::CoreError;
use crate::rate_limit::TorrentRateLimiter;

/// Default maximum HTTP response header size (`16 KiB`).
pub const MAX_WEBSEED_HEADER_BYTES: usize = 16 * 1024;
/// Default maximum single Web Seed piece/range payload (`16 MiB`).
pub const DEFAULT_MAX_WEBSEED_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum HTTP 30x redirects for a Web Seed request (`5`).
pub const DEFAULT_WEBSEED_MAX_REDIRECTS: usize = 5;
/// Default per-hop connect/read timeout for Web Seed requests (`15 s`).
pub const DEFAULT_WEBSEED_TIMEOUT_MS: u64 = 15_000;

/// Configuration for [`WebSeedClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSeedConfig {
    pub ssrf_policy: SsrfPolicy,
    pub allow_idna: bool,
    pub allow_i2p_mixed: bool,
    /// Explicitly opt in to sending WebSeed HTTP requests using remote proxy DNS when
    /// `CompartmentPolicy::Proxy { proxy_hostnames: true, .. }` is active (`false` by default).
    pub allow_remote_proxy_dns_webseeds: bool,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
}

impl Default for WebSeedConfig {
    fn default() -> Self {
        Self {
            ssrf_policy: SsrfPolicy::Strict,
            allow_idna: false,
            allow_i2p_mixed: false,
            allow_remote_proxy_dns_webseeds: false,
            max_redirects: DEFAULT_WEBSEED_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_WEBSEED_BODY_BYTES,
        }
    }
}

impl WebSeedConfig {
    const fn url_policy(&self) -> TrackerUrlPolicy {
        TrackerUrlPolicy {
            ssrf_policy: self.ssrf_policy,
            allow_idna: self.allow_idna,
            allow_i2p_mixed: self.allow_i2p_mixed,
        }
    }
}

/// Compartment-bound BEP 19 HTTP(S) Web Seed fetcher.
#[derive(Clone)]
pub struct WebSeedClient {
    transport: Arc<dyn NetTransport>,
    tls: StrictTlsConfig,
    privacy: PrivacyPolicy,
    config: WebSeedConfig,
    allow_insecure_http: bool,
    allow_cross_origin_redirects: bool,
    allow_magnet_webseeds: bool,
    allow_overlay_webseeds: bool,
    timeout_ms: u64,
    pool: Arc<HttpConnectionPool>,
}

impl WebSeedClient {
    /// Creates a new Web Seed client bound exclusively to `transport` with strict
    /// Frontier BEP 19 defaults (HTTPS-only, same-origin redirects, off for magnets & overlays).
    #[must_use]
    pub fn new(
        transport: Arc<dyn NetTransport>,
        tls: StrictTlsConfig,
        privacy: PrivacyPolicy,
        config: WebSeedConfig,
    ) -> Self {
        Self {
            transport,
            tls,
            privacy,
            config,
            allow_insecure_http: false,
            allow_cross_origin_redirects: false,
            allow_magnet_webseeds: false,
            allow_overlay_webseeds: false,
            timeout_ms: DEFAULT_WEBSEED_TIMEOUT_MS,
            pool: Arc::new(HttpConnectionPool::default()),
        }
    }

    /// Opts in to plaintext `http://` WebSeed URLs (default `false`: HTTPS-only).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Opts in to cross-origin WebSeed redirects (default `false`: same-origin only).
    #[must_use]
    pub const fn with_allow_cross_origin_redirects(mut self, allow: bool) -> Self {
        self.allow_cross_origin_redirects = allow;
        self
    }

    /// Opts in to WebSeeds (`ws=`) sourced from magnet metadata (default `false`).
    #[must_use]
    pub const fn with_allow_magnet_webseeds(mut self, allow: bool) -> Self {
        self.allow_magnet_webseeds = allow;
        self
    }

    /// Opts in to WebSeeds inside overlay compartments such as `I2pSam` (default `false`).
    #[must_use]
    pub const fn with_allow_overlay_webseeds(mut self, allow: bool) -> Self {
        self.allow_overlay_webseeds = allow;
        self
    }

    /// Sets the per-hop connect and response timeout in milliseconds (default `15_000`).
    #[must_use]
    pub const fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = if timeout_ms == 0 { 1 } else { timeout_ms };
        self
    }

    /// Drops all idle keep-alive HTTP/TLS connections cached in this WebSeed client's pool.
    pub fn clear_pool(&self) {
        self.pool.clear();
    }

    /// Returns the number of idle HTTP/TLS connections currently cached in this client's pool.
    #[must_use]
    pub fn pool_idle_count(&self) -> usize {
        self.pool.idle_count()
    }

    /// Checks whether BEP 19 WebSeeds are permitted under the active compartment and metadata origin.
    pub fn is_webseed_allowed(&self, from_magnet: bool) -> Result<(), CoreError> {
        if matches!(self.transport.policy(), CompartmentPolicy::Unconfigured) {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "network compartment is not configured; complete initial setup".to_owned(),
            )));
        }
        if matches!(self.transport.policy(), CompartmentPolicy::I2pSam { .. })
            && !self.allow_overlay_webseeds
        {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "WebSeed disabled by default inside overlay compartments".to_owned(),
            )));
        }
        if from_magnet && !self.allow_magnet_webseeds {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "WebSeed disabled by default for magnet-acquired metadata".to_owned(),
            )));
        }
        Ok(())
    }

    /// Resolves the BEP 19 `url-list` URL for file `file_index` inside `metainfo`.
    ///
    /// Returns `None` for BEP 47 virtual pad files (`file.is_pad`) or empty/symlink files,
    /// guaranteeing zero HTTP requests are ever issued for virtual padding.
    #[must_use]
    pub fn resolve_file_url(
        base_url: &str,
        metainfo: &TorrentMetainfo,
        file_index: usize,
    ) -> Option<String> {
        let file = metainfo.files.get(file_index)?;
        if file.is_pad || file.is_symlink() || file.length == 0 {
            return None;
        }
        let trimmed = base_url.trim();
        if trimmed.is_empty() {
            return None;
        }
        if metainfo.is_single_file {
            if trimmed.ends_with('/') {
                let name_enc = encode_path_segment(&metainfo.name);
                Some(format!("{trimmed}{name_enc}"))
            } else {
                Some(trimmed.to_owned())
            }
        } else {
            let mut out = if trimmed.ends_with('/') {
                trimmed.to_owned()
            } else {
                format!("{trimmed}/")
            };
            out.push_str(&encode_path_segment(&metainfo.name));
            for seg in &file.path {
                out.push('/');
                out.push_str(&encode_path_segment(seg));
            }
            Some(out)
        }
    }

    /// Downloads a complete piece (`piece_index`) from `base_url` according to BEP 19,
    /// synthesizing zero bytes locally for any [`PieceSpan::VirtualZeroPad`] slices without
    /// issuing HTTP requests for `.pad` files.
    pub async fn fetch_piece(
        &self,
        base_url: &str,
        metainfo: &TorrentMetainfo,
        piece_index: u32,
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_piece_for_origin(base_url, metainfo, piece_index, false)
            .await
    }

    /// Downloads a complete piece (`piece_index`) while enforcing magnet-origin WebSeed policy.
    pub async fn fetch_piece_for_origin(
        &self,
        base_url: &str,
        metainfo: &TorrentMetainfo,
        piece_index: u32,
        from_magnet: bool,
    ) -> Result<Vec<u8>, CoreError> {
        self.is_webseed_allowed(from_magnet)?;
        let spans = metainfo.v1_piece_spans(piece_index);
        if spans.is_empty() {
            return Err(CoreError::Net(NetError::InvalidEndpoint(format!(
                "piece {piece_index} has no spans"
            ))));
        }

        let torrent_scope = format!(
            "webseed:t{}",
            encode_lower_hex(&metainfo.info_hashes.primary_v1_or_truncated().0)
        );
        let mut out = Vec::new();
        for span in spans {
            match span {
                PieceSpan::VirtualZeroPad { len } => {
                    let len_usize = usize::try_from(len).map_err(|_| {
                        CoreError::Net(NetError::PolicyRejected(
                            "virtual pad span exceeds usize".to_owned(),
                        ))
                    })?;
                    let new_len = out.len().saturating_add(len_usize);
                    if new_len > self.config.max_body_bytes {
                        return Err(CoreError::Net(NetError::PolicyRejected(
                            "webseed piece exceeds max_body_bytes".to_owned(),
                        )));
                    }
                    out.resize(new_len, 0);
                }
                PieceSpan::FileSlice {
                    file_index,
                    file_offset,
                    len,
                } => {
                    if len == 0 {
                        continue;
                    }
                    let len_usize = usize::try_from(len).map_err(|_| {
                        CoreError::Net(NetError::PolicyRejected(
                            "webseed slice length exceeds usize".to_owned(),
                        ))
                    })?;
                    if out.len().saturating_add(len_usize) > self.config.max_body_bytes {
                        return Err(CoreError::Net(NetError::PolicyRejected(
                            "webseed piece exceeds max_body_bytes".to_owned(),
                        )));
                    }
                    let file_len = metainfo
                        .files
                        .get(file_index)
                        .map(|f| f.length)
                        .ok_or_else(|| {
                            CoreError::Net(NetError::InvalidEndpoint(
                                "invalid file_index in piece span".to_owned(),
                            ))
                        })?;
                    let file_url = Self::resolve_file_url(base_url, metainfo, file_index)
                        .ok_or_else(|| {
                            CoreError::Net(NetError::InvalidEndpoint(
                                "webseed cannot target pad/empty/symlink file".to_owned(),
                            ))
                        })?;
                    let chunk = self
                        .fetch_range_for_origin_scoped(
                            &file_url,
                            file_offset,
                            len,
                            file_len,
                            metainfo.is_private,
                            from_magnet,
                            Some(torrent_scope.as_str()),
                        )
                        .await?;
                    if out.len().saturating_add(chunk.len()) > self.config.max_body_bytes {
                        return Err(CoreError::Net(NetError::PolicyRejected(
                            "webseed piece exceeds max_body_bytes".to_owned(),
                        )));
                    }
                    out.extend_from_slice(&chunk);
                }
            }
        }
        Ok(out)
    }

    /// Downloads a complete piece like [`Self::fetch_piece_for_origin`], drawing the bytes it is
    /// about to transfer from the session's `Global -> Torrent` download buckets first, so web
    /// seeds obey the same bandwidth limits as peer traffic.
    ///
    /// The whole piece is reserved *before* the HTTP request is issued and the request then runs
    /// unthrottled: the long-run rate obeys the limits, while the wire burst is one piece. This
    /// keeps the per-hop response timeout meaningful (a body read paced below a slow limit would
    /// otherwise trip it). The reservation is refunded if the fetch fails or is cancelled; BEP 47
    /// pad spans are synthesized locally and are not charged.
    pub async fn fetch_piece_rate_limited(
        &self,
        base_url: &str,
        metainfo: &TorrentMetainfo,
        piece_index: u32,
        from_magnet: bool,
        limiter: &TorrentRateLimiter,
    ) -> Result<Vec<u8>, CoreError> {
        // Policy first: a fetch that is going to be refused must not consume bandwidth budget.
        self.is_webseed_allowed(from_magnet)?;
        let wire_bytes: u64 = metainfo
            .v1_piece_spans(piece_index)
            .iter()
            .map(|span| match span {
                PieceSpan::FileSlice { len, .. } => *len,
                PieceSpan::VirtualZeroPad { .. } => 0,
            })
            .fold(0_u64, u64::saturating_add);
        let wire_bytes = usize::try_from(wire_bytes)
            .ok()
            .filter(|&n| n <= self.config.max_body_bytes)
            .ok_or_else(|| {
                CoreError::Net(NetError::PolicyRejected(
                    "webseed piece exceeds max_body_bytes".to_owned(),
                ))
            })?;
        let reservation = limiter.reserve_dl(wire_bytes).await;
        let piece = self
            .fetch_piece_for_origin(base_url, metainfo, piece_index, from_magnet)
            .await?;
        reservation.commit(wire_bytes);
        Ok(piece)
    }

    /// Fetches exact byte range `[offset .. offset + len)` from `url` via HTTP `Range`
    /// while enforcing strict WebSeed policy (HTTPS-only, same-origin redirects,
    /// `Accept-Encoding: identity`, exact `206` `Content-Range`, SSRF/IDNA, and timeouts).
    ///
    /// Treats the URL as coming from a `.torrent` file; use [`Self::fetch_range_for_origin`] to
    /// apply the magnet-origin policy.
    pub async fn fetch_range(
        &self,
        url: &str,
        offset: u64,
        len: u64,
        expected_file_len: u64,
        is_private_torrent: bool,
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_range_for_origin(
            url,
            offset,
            len,
            expected_file_len,
            is_private_torrent,
            false,
        )
        .await
    }

    /// [`Self::fetch_range`] with the web seed's real origin: `from_magnet == true` is refused
    /// unless magnet web seeds were explicitly enabled.
    pub async fn fetch_range_for_origin(
        &self,
        url: &str,
        offset: u64,
        len: u64,
        expected_file_len: u64,
        is_private_torrent: bool,
        from_magnet: bool,
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_range_for_origin_scoped(
            url,
            offset,
            len,
            expected_file_len,
            is_private_torrent,
            from_magnet,
            None,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    async fn fetch_range_for_origin_scoped(
        &self,
        url: &str,
        offset: u64,
        len: u64,
        expected_file_len: u64,
        is_private_torrent: bool,
        from_magnet: bool,
        isolation_scope: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        self.is_webseed_allowed(from_magnet)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let len_usize = usize::try_from(len).map_err(|_| {
            CoreError::Net(NetError::PolicyRejected(
                "requested webseed range exceeds usize".to_owned(),
            ))
        })?;
        if len_usize > self.config.max_body_bytes {
            return Err(CoreError::Net(NetError::PolicyRejected(format!(
                "webseed range length {len_usize} exceeds max_body_bytes {}",
                self.config.max_body_bytes
            ))));
        }

        let end_inclusive = offset
            .checked_add(len)
            .and_then(|end| end.checked_sub(1))
            .ok_or_else(|| {
                CoreError::Net(NetError::InvalidEndpoint("range overflow".to_owned()))
            })?;
        let range_val = format!("bytes={offset}-{end_inclusive}");
        let resp = self
            .execute_compartment_get(
                url,
                &[("Range", range_val.as_str())],
                len_usize.min(self.config.max_body_bytes),
                is_private_torrent,
                true,
                isolation_scope,
            )
            .await?;

        if resp.status == 206 {
            if resp.body.len() != len_usize {
                return Err(CoreError::Net(NetError::InvalidEndpoint(format!(
                    "webseed 206 body length {} != requested {len_usize}",
                    resp.body.len()
                ))));
            }
            validate_exact_content_range(&resp.headers, offset, end_inclusive, expected_file_len)?;
            return Ok(resp.body);
        }
        if resp.status == 200 && offset == 0 && len == expected_file_len {
            if resp.body.len() != len_usize {
                return Err(CoreError::Net(NetError::InvalidEndpoint(format!(
                    "webseed 200 body length {} != expected {len_usize}",
                    resp.body.len()
                ))));
            }
            return Ok(resp.body);
        }
        Err(CoreError::Net(NetError::PolicyRejected(format!(
            "webseed HTTP status {} rejected for range {offset}-{end_inclusive}",
            resp.status
        ))))
    }

    /// Fetches a bounded HTTP(S) payload (such as an RSS feed or `.torrent` file)
    /// strictly inside the active [`NetTransport`] compartment using an explicit
    /// `Connection: close` unpooled socket.
    pub async fn fetch_url_bytes(
        &self,
        url: &str,
        max_body_bytes: usize,
        is_private_torrent: bool,
    ) -> Result<Vec<u8>, CoreError> {
        self.fetch_url_bytes_scoped(url, max_body_bytes, is_private_torrent, None)
            .await
    }

    /// Fetches a bounded HTTP(S) payload strictly inside the active [`NetTransport`]
    /// compartment, isolating keep-alive reuse strictly to `isolation_scope` when `Some(...)`
    /// and forcing an unpooled `Connection: close` fetch when `None`.
    pub async fn fetch_url_bytes_scoped(
        &self,
        url: &str,
        max_body_bytes: usize,
        is_private_torrent: bool,
        isolation_scope: Option<&str>,
    ) -> Result<Vec<u8>, CoreError> {
        let resp = self
            .execute_compartment_get(
                url,
                &[],
                max_body_bytes,
                is_private_torrent,
                false,
                isolation_scope,
            )
            .await?;
        if resp.status != 200 {
            let safe_url = bt_state::redact_sensitive(url);
            return Err(CoreError::Net(NetError::PolicyRejected(format!(
                "HTTP status {} rejected for {safe_url}",
                resp.status
            ))));
        }
        Ok(resp.body)
    }

    async fn execute_compartment_get(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
        max_body_bytes: usize,
        is_private_torrent: bool,
        strict_webseed_policy: bool,
        isolation_scope: Option<&str>,
    ) -> Result<RawHttpResponse, CoreError> {
        let mut current = self.parse_and_validate_initial_url(url)?;
        if strict_webseed_policy
            && !self.allow_insecure_http
            && current.scheme != TrackerScheme::Https
        {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "strict WebSeed policy requires HTTPS URLs".to_owned(),
            )));
        }
        let initial_origin = current.origin();
        let url_policy = self.config.url_policy();
        let mut is_redirect = false;
        let timeout = Duration::from_millis(self.timeout_ms);

        for hop in 0..=self.config.max_redirects {
            self.check_compartment_allows(&current, strict_webseed_policy)?;
            let target = self
                .resolve_ssrf_checked_target(&current, is_redirect)
                .await?;

            let mut headers = Vec::with_capacity(extra_headers.len().saturating_add(3));
            for &(k, v) in extra_headers {
                headers.push((k.to_owned(), v.to_owned()));
            }
            headers.push(("Accept-Encoding".to_owned(), "identity".to_owned()));
            let ua = effective_user_agent(&self.privacy, is_private_torrent);
            if !ua.is_empty() {
                headers.push(("User-Agent".to_owned(), ua.to_owned()));
            }
            if current.origin() == initial_origin
                && let Some(ref ui) = current.userinfo
            {
                let b64 = encode_base64_str(ui.as_bytes());
                headers.push(("Authorization".to_owned(), format!("Basic {b64}")));
            }

            let resp = tokio::time::timeout(
                timeout,
                self.send_http_range_once(
                    target,
                    &current,
                    &headers,
                    max_body_bytes,
                    isolation_scope,
                ),
            )
            .await
            .map_err(|_| CoreError::Net(NetError::TimedOut))??;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop >= self.config.max_redirects {
                    return Err(CoreError::Net(NetError::PolicyRejected(format!(
                        "exceeded max redirects ({})",
                        self.config.max_redirects
                    ))));
                }
                let Some(location) = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
                else {
                    return Err(CoreError::Net(NetError::InvalidEndpoint(
                        "HTTP redirect missing Location header".to_owned(),
                    )));
                };
                let next = validate_redirect_url(&current, location, &url_policy)?;
                if strict_webseed_policy
                    && !self.allow_cross_origin_redirects
                    && next.origin() != initial_origin
                {
                    return Err(CoreError::Net(NetError::PolicyRejected(
                        "strict WebSeed policy blocks cross-origin redirects".to_owned(),
                    )));
                }
                if strict_webseed_policy
                    && !self.allow_insecure_http
                    && next.scheme != TrackerScheme::Https
                {
                    return Err(CoreError::Net(NetError::PolicyRejected(
                        "strict WebSeed policy requires HTTPS URLs".to_owned(),
                    )));
                }
                current = next;
                is_redirect = true;
                continue;
            }

            return Ok(resp);
        }

        Err(CoreError::Net(NetError::PolicyRejected(
            "HTTP redirect loop exceeded".to_owned(),
        )))
    }

    fn parse_and_validate_initial_url(&self, raw: &str) -> Result<ParsedTrackerUrl, CoreError> {
        let parsed = parse_tracker_url_basic(raw)?;
        if !matches!(parsed.scheme, TrackerScheme::Http | TrackerScheme::Https) {
            return Err(CoreError::Tracker(TrackerError::UnsupportedScheme(
                bt_state::redact_sensitive(raw),
            )));
        }
        if !self.config.allow_idna {
            check_no_idna_punycode(&parsed.host)?;
        }
        validate_ssrf_host_and_path(&parsed.host, &parsed.path, self.config.ssrf_policy, false)?;
        Ok(parsed)
    }

    fn check_compartment_allows(
        &self,
        parsed: &ParsedTrackerUrl,
        strict_webseed_policy: bool,
    ) -> Result<(), CoreError> {
        let policy = self.transport.policy();
        if matches!(policy, CompartmentPolicy::Unconfigured) {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "network compartment is not configured; complete initial setup".to_owned(),
            )));
        }
        let is_i2p_compartment = matches!(policy, CompartmentPolicy::I2pSam { .. });
        if is_i2p_compartment && strict_webseed_policy && !self.allow_overlay_webseeds {
            return Err(CoreError::Net(NetError::PolicyRejected(
                "WebSeed disabled by default inside overlay compartments".to_owned(),
            )));
        }
        if !self.config.allow_i2p_mixed && parsed.is_i2p && !is_i2p_compartment {
            return Err(CoreError::Net(NetError::PolicyRejected(
                ".i2p webseed blocked outside I2P compartment".to_owned(),
            )));
        }
        if let Ok(ip) = parsed.host.parse::<IpAddr>() {
            match (policy, ip) {
                (
                    CompartmentPolicy::VpnInterface {
                        address_family: AddressFamilyPolicy::Ipv4Only,
                        ..
                    },
                    IpAddr::V6(_),
                ) => {
                    return Err(CoreError::Net(NetError::AddressFamilySuppressed {
                        family: "ipv6",
                    }));
                }
                (
                    CompartmentPolicy::VpnInterface {
                        address_family: AddressFamilyPolicy::Ipv6Only,
                        ..
                    },
                    IpAddr::V4(_),
                ) => {
                    return Err(CoreError::Net(NetError::AddressFamilySuppressed {
                        family: "ipv4",
                    }));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn resolve_ssrf_checked_target(
        &self,
        parsed: &ParsedTrackerUrl,
        is_redirect: bool,
    ) -> Result<TargetEndpoint, CoreError> {
        let policy = self.transport.policy();
        if matches!(
            policy,
            CompartmentPolicy::Proxy {
                proxy_hostnames: true,
                ..
            }
        ) {
            bt_tracker::validate_proxy_remote_dns_host(&parsed.host, self.config.ssrf_policy)?;
            let clean = parsed
                .host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(ip) = clean.parse::<IpAddr>() {
                validate_ssrf_ip(ip, &parsed.path, self.config.ssrf_policy, is_redirect)?;
                return Ok(TargetEndpoint::SocketAddr(SocketAddr::new(ip, parsed.port)));
            }
            if !self.config.allow_remote_proxy_dns_webseeds {
                return Err(CoreError::Tracker(TrackerError::SsrfBlocked(
                    "WebSeed remote proxy DNS resolution disabled by default (allow_remote_proxy_dns_webseeds=false)"
                        .to_owned(),
                )));
            }
            return Ok(parsed.target_endpoint());
        }
        if matches!(policy, CompartmentPolicy::I2pSam { .. }) {
            return Ok(parsed.target_endpoint());
        }

        let clean = parsed
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            validate_ssrf_ip(ip, &parsed.path, self.config.ssrf_policy, is_redirect)?;
            return Ok(TargetEndpoint::SocketAddr(SocketAddr::new(ip, parsed.port)));
        }

        let family = match policy {
            CompartmentPolicy::VpnInterface { address_family, .. } => *address_family,
            _ => AddressFamilyPolicy::AutoFromInterface,
        };
        let ips = self
            .transport
            .dns()
            .resolve(clean, family)
            .await
            .map_err(NetError::Dns)?;
        for &ip in &ips {
            validate_ssrf_ip(ip, &parsed.path, self.config.ssrf_policy, is_redirect)?;
        }
        let chosen = ips
            .into_iter()
            .next()
            .ok_or(CoreError::Net(NetError::Dns(bt_net::DnsError::NoRecords)))?;
        Ok(TargetEndpoint::SocketAddr(SocketAddr::new(
            chosen,
            parsed.port,
        )))
    }

    async fn send_http_range_once(
        &self,
        target: TargetEndpoint,
        url: &ParsedTrackerUrl,
        headers: &[(String, String)],
        max_expected_body: usize,
        isolation_scope: Option<&str>,
    ) -> Result<RawHttpResponse, CoreError> {
        let req_target = validate_http_request_target(&url.path_and_query)?;
        let host_header = url.host_header();
        if host_header.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(CoreError::Net(NetError::InvalidEndpoint(
                "HTTP Host header contains invalid characters".to_owned(),
            )));
        }

        let clean_scope = isolation_scope.map(str::trim).filter(|s| !s.is_empty());
        let conn_hdr = if clean_scope.is_some() {
            "keep-alive"
        } else {
            "close"
        };
        let mut wire = format!(
            "GET {req_target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: {conn_hdr}\r\n"
        );
        for (k, v) in headers {
            validate_http_header(k, v)?;
            wire.push_str(&format!("{k}: {v}\r\n"));
        }
        wire.push_str("\r\n");

        let pinned_ip = match target {
            TargetEndpoint::SocketAddr(sa) => Some(sa.ip()),
            TargetEndpoint::HostPort { .. } => None,
        };
        let pool_key = clean_scope.map(|scope| {
            let scoped_origin = format!(
                "{scope}:{}:{}:{}",
                if url.scheme == TrackerScheme::Https {
                    "https"
                } else {
                    "http"
                },
                url.host.to_ascii_lowercase(),
                url.port
            );
            HttpPoolKey {
                compartment_tag: compartment_identity_tag(self.transport.policy()),
                isolation_scope: scoped_origin,
                is_https: url.scheme == TrackerScheme::Https,
                host: url.host.to_ascii_lowercase(),
                port: url.port,
                pinned_ip,
            }
        });

        let cap = max_expected_body.min(self.config.max_body_bytes);
        let pool_gen = self.pool.generation();
        let mut pooled = pool_key.as_ref().and_then(|key| self.pool.checkout(key));
        let attempts = if pooled.is_some() { 2_u8 } else { 1_u8 };

        for attempt in 0..attempts {
            let from_pool = pooled.is_some();
            let mut stream: Box<dyn TransportStream> = if let Some(existing) = pooled.take() {
                existing
            } else {
                let tcp = self.transport.connect_tcp(target.clone()).await?;
                if url.scheme == TrackerScheme::Https {
                    Box::new(RustlsTransportStream::connect(tcp, &self.tls, &url.host).await?)
                } else {
                    tcp
                }
            };

            if let Err(err) = write_all(&mut *stream, wire.as_bytes()).await {
                let _ = stream.shutdown().await;
                if from_pool
                    && attempt.saturating_add(1) < attempts
                    && matches!(err, NetError::ConnectionReset | NetError::BrokenPipe)
                {
                    continue;
                }
                return Err(CoreError::Net(err));
            }
            if let Err(err) = stream.flush().await {
                let _ = stream.shutdown().await;
                if from_pool
                    && attempt.saturating_add(1) < attempts
                    && matches!(err, NetError::ConnectionReset | NetError::BrokenPipe)
                {
                    continue;
                }
                return Err(CoreError::Net(err));
            }

            match read_http_response_incremental(&mut *stream, MAX_WEBSEED_HEADER_BYTES, cap, false)
                .await
            {
                Ok(resp) => {
                    if let (true, Some(key)) = (resp.keep_alive, pool_key)
                        && self.pool.generation() == pool_gen
                    {
                        self.pool.checkin_for_generation(key, stream, pool_gen);
                    } else {
                        let _ = stream.shutdown().await;
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let _ = stream.shutdown().await;
                    if from_pool
                        && attempt.saturating_add(1) < attempts
                        && matches!(err, NetError::ConnectionReset | NetError::BrokenPipe)
                    {
                        continue;
                    }
                    return Err(CoreError::Net(err));
                }
            }
        }

        Err(CoreError::Net(NetError::ConnectionReset))
    }
}

fn validate_exact_content_range(
    headers: &[(String, String)],
    expected_start: u64,
    expected_end_inclusive: u64,
    expected_file_len: u64,
) -> Result<(), CoreError> {
    let raw = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-range"))
        .map(|(_, v)| v.trim())
        .ok_or_else(|| {
            CoreError::Net(NetError::PolicyRejected(
                "webseed 206 response missing Content-Range header".to_owned(),
            ))
        })?;
    let rest = raw
        .strip_prefix("bytes ")
        .or_else(|| raw.strip_prefix("BYTES "))
        .ok_or_else(|| {
            CoreError::Net(NetError::PolicyRejected(format!(
                "webseed Content-Range '{raw}' missing 'bytes ' unit"
            )))
        })?;
    let (range_part, total_part) = rest.trim().split_once('/').ok_or_else(|| {
        CoreError::Net(NetError::PolicyRejected(format!(
            "webseed Content-Range '{raw}' missing '/total'"
        )))
    })?;
    let (start_s, end_s) = range_part.trim().split_once('-').ok_or_else(|| {
        CoreError::Net(NetError::PolicyRejected(format!(
            "webseed Content-Range '{raw}' missing 'start-end'"
        )))
    })?;
    let start = start_s.trim().parse::<u64>().map_err(|_| {
        CoreError::Net(NetError::PolicyRejected(format!(
            "invalid Content-Range start '{start_s}'"
        )))
    })?;
    let end = end_s.trim().parse::<u64>().map_err(|_| {
        CoreError::Net(NetError::PolicyRejected(format!(
            "invalid Content-Range end '{end_s}'"
        )))
    })?;
    if start != expected_start || end != expected_end_inclusive {
        return Err(CoreError::Net(NetError::PolicyRejected(format!(
            "webseed Content-Range '{start}-{end}' != requested '{expected_start}-{expected_end_inclusive}'"
        ))));
    }
    let total_trimmed = total_part.trim();
    if total_trimmed != "*" {
        let total = total_trimmed.parse::<u64>().map_err(|_| {
            CoreError::Net(NetError::PolicyRejected(format!(
                "invalid Content-Range total '{total_trimmed}'"
            )))
        })?;
        if total != expected_file_len {
            return Err(CoreError::Net(NetError::PolicyRejected(format!(
                "webseed Content-Range total {total} != expected file length {expected_file_len}"
            ))));
        }
    }
    Ok(())
}

async fn write_all(stream: &mut dyn TransportStream, mut data: &[u8]) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = stream.write(data).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        let (_, rest) = data.split_at(n);
        data = rest;
    }
    Ok(())
}

fn encode_path_segment(seg: &str) -> String {
    percent_encode_str(seg)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn encode_base64_str(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0_usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1_opt = input.get(i.saturating_add(1)).copied();
        let b2_opt = input.get(i.saturating_add(2)).copied();
        let b1 = b1_opt.unwrap_or(0);
        let b2 = b2_opt.unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        let idx0 = ((triple >> 18) & 0x3F) as usize;
        let idx1 = ((triple >> 12) & 0x3F) as usize;
        let idx2 = ((triple >> 6) & 0x3F) as usize;
        let idx3 = (triple & 0x3F) as usize;

        out.push(char::from(TABLE.get(idx0).copied().unwrap_or(b'A')));
        out.push(char::from(TABLE.get(idx1).copied().unwrap_or(b'A')));
        if b1_opt.is_some() {
            out.push(char::from(TABLE.get(idx2).copied().unwrap_or(b'A')));
        } else {
            out.push('=');
        }
        if b2_opt.is_some() {
            out.push(char::from(TABLE.get(idx3).copied().unwrap_or(b'A')));
        } else {
            out.push('=');
        }
        i = i.saturating_add(3);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use bt_bencode::{BencodeValue, encode_value};
    use bt_metainfo::parse_torrent;
    use bt_net::{
        CompartmentPolicy, DnsPolicy, NetError, PrivacyPolicy, SimNetHarness, StrictTlsConfig,
    };
    use sha1::{Digest as _, Sha1};

    use super::{WebSeedClient, WebSeedConfig};
    use crate::CoreError;

    #[tokio::test]
    async fn fetch_piece_enforces_cumulative_max_body_bytes_across_file_spans() {
        let harness = SimNetHarness::new(0x11_0011);
        harness.add_interface(
            "eth0",
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))],
        );
        let tls = StrictTlsConfig::with_custom_roots(std::iter::empty())
            .unwrap_or_else(|e| panic!("tls init: {e}"));
        let tr = Arc::new(harness.transport(
            CompartmentPolicy::Clearnet {
                dns_policy: DnsPolicy::InterfaceDnsOnly,
            },
            "eth0",
            tls,
        ));

        let client = WebSeedClient::new(
            tr,
            StrictTlsConfig::with_custom_roots(std::iter::empty())
                .unwrap_or_else(|e| panic!("tls: {e}")),
            PrivacyPolicy::default(),
            WebSeedConfig {
                max_body_bytes: 1_024,
                ..WebSeedConfig::default()
            },
        )
        .with_allow_insecure_http(true);

        // Two 8 KiB files sharing a single 16 KiB piece (piece 0 has two FileSlice spans of 8_192).
        let piece_data = [0xAA_u8; 16_384];
        let digest: [u8; 20] = Sha1::digest(piece_data).into();
        let make_file = |name: &str| {
            let mut d = BTreeMap::new();
            d.insert(b"length".to_vec(), BencodeValue::Int(8_192));
            d.insert(
                b"path".to_vec(),
                BencodeValue::List(vec![BencodeValue::Bytes(name.as_bytes().to_vec())]),
            );
            BencodeValue::Dict(d)
        };
        let mut info = BTreeMap::new();
        info.insert(b"name".to_vec(), BencodeValue::Bytes(b"bundle".to_vec()));
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(digest.to_vec()));
        info.insert(
            b"files".to_vec(),
            BencodeValue::List(vec![make_file("a.bin"), make_file("b.bin")]),
        );
        let mut root = BTreeMap::new();
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let meta = parse_torrent(&encode_value(&BencodeValue::Dict(root)))
            .unwrap_or_else(|e| panic!("parse torrent: {e}"));

        let err = client
            .fetch_piece_for_origin("http://198.51.100.10:8080/dl/", &meta, 0, false)
            .await;
        assert!(matches!(
            err,
            Err(CoreError::Net(NetError::PolicyRejected(ref msg)))
                if msg.contains("max_body_bytes")
        ));
    }
}
