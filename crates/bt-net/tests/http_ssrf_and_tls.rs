//! Regression tests: SSRF validation on **every** `CompartmentHttpClient` hop
//! (initial request and each redirect), with DNS answers pinned to the validated address.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bt_net::{
    AddressFamilyPolicy, CompartmentHttpClient, CompartmentPolicy, DnsError, DnsPolicy,
    DnsResolver, HttpSsrfPolicy, NetError, NetTransport, PrivacyPolicy, SimNetHarness,
    StrictTlsConfig, TargetEndpoint, TransportDatagram, TransportListener, TransportStream,
};
use bt_sim::BoxFuture;
use tokio::task::JoinHandle;

const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 5);
const PUBLIC_ORIGIN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);
const LAN_A: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 5);
const LAN_B: Ipv4Addr = Ipv4Addr::new(192, 168, 7, 5);
const PRIVATE_PORT: u16 = 8080;

const PUBLIC_BODY: &str = "public-ok";
const PRIVATE_BODY: &str = "private-ok";

fn empty_tls() -> StrictTlsConfig {
    match StrictTlsConfig::with_custom_roots(std::iter::empty()) {
        Ok(tls) => tls,
        Err(e) => panic!("tls config: {e}"),
    }
}

fn clearnet() -> CompartmentPolicy {
    CompartmentPolicy::Clearnet {
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

async fn write_all(stream: &mut dyn TransportStream, mut data: &[u8]) -> Result<(), NetError> {
    while !data.is_empty() {
        let n = stream.write(data).await?;
        if n == 0 {
            return Err(NetError::BrokenPipe);
        }
        data = data.get(n..).unwrap_or(&[]);
    }
    stream.flush().await
}

async fn read_request_head(stream: &mut dyn TransportStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 2048];
    loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(tmp.get(..n).unwrap_or(&[]));
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Public origin: `GET /r/<n>` answers `302 Location: locations[n]`; anything else answers a
/// keep-alive `200` so the connection is eligible for pooling.
fn spawn_public_origin(
    mut listener: Box<dyn TransportListener>,
    locations: Vec<String>,
) -> JoinHandle<()> {
    let locations = Arc::new(locations);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let locations = Arc::clone(&locations);
            // One task per connection, serving requests until the client closes it, so a
            // pooled keep-alive socket keeps working for follow-up requests.
            tokio::spawn(async move {
                loop {
                    let head = read_request_head(&mut *stream).await;
                    if head.is_empty() {
                        break;
                    }
                    let redirect = head
                        .split_whitespace()
                        .nth(1)
                        .and_then(|path| path.strip_prefix("/r/"))
                        .and_then(|n| n.parse::<usize>().ok())
                        .and_then(|n| locations.get(n));
                    let resp = redirect.map_or_else(
                        || {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{PUBLIC_BODY}",
                                PUBLIC_BODY.len()
                            )
                        },
                        |location| {
                            format!(
                                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                            )
                        },
                    );
                    if write_all(&mut *stream, resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

/// Private/loopback target: counts every accepted connection, so a test can prove the client
/// never even opened a socket to it.
fn spawn_private_target(
    mut listener: Box<dyn TransportListener>,
    hits: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            let _ = read_request_head(&mut *stream).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PRIVATE_BODY}",
                PRIVATE_BODY.len()
            );
            let _ = write_all(&mut *stream, resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    })
}

struct Rig {
    harness: SimNetHarness,
    transport: Arc<dyn NetTransport>,
    private_hits: Arc<AtomicUsize>,
    tasks: Vec<JoinHandle<()>>,
}

impl Rig {
    fn client(&self, scope: &str) -> CompartmentHttpClient {
        CompartmentHttpClient::new(
            Arc::clone(&self.transport),
            empty_tls(),
            PrivacyPolicy::default(),
            scope,
        )
        .with_timeout_ms(5_000)
    }

    fn hits(&self) -> usize {
        self.private_hits.load(Ordering::SeqCst)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn build_rig(seed: u64, locations: Vec<String>) -> Rig {
    let harness = SimNetHarness::new(seed);
    harness.add_interface("wan", vec![IpAddr::V4(CLIENT_V4), IpAddr::V6(CLIENT_V6)]);
    harness.add_interface("origin", vec![IpAddr::V4(PUBLIC_ORIGIN)]);
    harness.add_interface("lan_a", vec![IpAddr::V4(LAN_A)]);
    harness.add_interface("lan_b", vec![IpAddr::V4(LAN_B)]);
    harness.add_interface(
        "lo",
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    );
    harness.add_dns_record("cdn.example.com", vec![IpAddr::V4(PUBLIC_ORIGIN)]);
    harness.add_dns_record("intranet.example.com", vec![IpAddr::V4(LAN_A)]);
    harness.add_dns_record(
        "rebind.example.com",
        vec![IpAddr::V4(PUBLIC_ORIGIN), IpAddr::V4(LAN_A)],
    );

    let private_hits = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();

    let origin_tr = harness.transport(clearnet(), "origin", empty_tls());
    let Ok(origin_listener) = origin_tr.listen_tcp(80).await else {
        panic!("public origin listener must bind");
    };
    tasks.push(spawn_public_origin(origin_listener, locations));

    for if_name in ["lan_a", "lan_b"] {
        let tr = harness.transport(clearnet(), if_name, empty_tls());
        let Ok(listener) = tr.listen_tcp(PRIVATE_PORT).await else {
            panic!("private listener on {if_name} must bind");
        };
        tasks.push(spawn_private_target(listener, Arc::clone(&private_hits)));
    }
    let lo_tr = harness.transport(clearnet(), "lo", empty_tls());
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let listener = match lo_tr.listen_tcp_explicit(SocketAddr::new(ip, PRIVATE_PORT)) {
            Ok(listener) => listener,
            Err(e) => panic!("loopback listener on {ip} must bind: {e}"),
        };
        tasks.push(spawn_private_target(listener, Arc::clone(&private_hits)));
    }

    let transport: Arc<dyn NetTransport> =
        Arc::new(harness.transport(clearnet(), "wan", empty_tls()));
    Rig {
        harness,
        transport,
        private_hits,
        tasks,
    }
}

/// Redirect targets an attacker-controlled public origin could point us at.
fn restricted_redirect_locations() -> Vec<(&'static str, String)> {
    vec![
        (
            "https loopback literal",
            format!("https://127.0.0.1:{PRIVATE_PORT}/"),
        ),
        (
            "RFC 1918 10/8 literal",
            format!("http://{LAN_A}:{PRIVATE_PORT}/ok"),
        ),
        (
            "RFC 1918 192.168/16 literal",
            format!("http://{LAN_B}:{PRIVATE_PORT}/ok"),
        ),
        (
            "IPv6 loopback literal",
            format!("http://[::1]:{PRIVATE_PORT}/ok"),
        ),
        (
            "IPv4-mapped IPv6 loopback literal",
            format!("http://[::ffff:127.0.0.1]:{PRIVATE_PORT}/ok"),
        ),
        (
            "hostname resolving to a private address",
            format!("http://intranet.example.com:{PRIVATE_PORT}/ok"),
        ),
        (
            "hostname with a mixed public + private answer",
            format!("http://rebind.example.com:{PRIVATE_PORT}/ok"),
        ),
        (
            "RFC 2544 benchmarking range literal",
            "http://198.18.0.1/".to_owned(),
        ),
        (
            "localhost name",
            format!("http://localhost:{PRIVATE_PORT}/"),
        ),
    ]
}

fn assert_ssrf_rejected(label: &str, res: &Result<bt_net::HttpResponse, NetError>) {
    match res {
        Err(NetError::PolicyRejected(msg)) => {
            assert!(
                msg.contains("SSRF"),
                "{label}: rejection must come from the SSRF policy, got: {msg}"
            );
        }
        other => panic!("{label}: expected an SSRF policy rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn redirects_to_loopback_private_and_mapped_targets_are_refused_by_default() {
    let cases = restricted_redirect_locations();
    let rig = build_rig(
        0x0219_0001,
        cases.iter().map(|(_, loc)| loc.clone()).collect(),
    )
    .await;
    let client = rig.client("ssrf-default");

    // Sanity: the rig is alive and a public destination is served under the default policy.
    let ok = client.get(format!("http://{PUBLIC_ORIGIN}/public")).await;
    match ok {
        Ok(resp) => {
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, PUBLIC_BODY.as_bytes());
        }
        Err(e) => panic!("public origin must be reachable under the default policy: {e}"),
    }
    let by_name = client.get("http://cdn.example.com/public").await;
    assert!(
        matches!(&by_name, Ok(resp) if resp.status == 200),
        "public hostname must be reachable under the default policy: {by_name:?}"
    );

    for (idx, (label, _)) in cases.iter().enumerate() {
        let res = client.get(format!("http://{PUBLIC_ORIGIN}/r/{idx}")).await;
        assert_ssrf_rejected(label, &res);
    }

    // The same destinations are refused as the *initial* request too.
    for (label, url) in &cases {
        let res = client.get(url.clone()).await;
        assert_ssrf_rejected(&format!("initial request: {label}"), &res);
    }

    assert_eq!(
        rig.hits(),
        0,
        "no socket may ever be opened to a private/loopback target under the default policy"
    );
}

#[tokio::test]
async fn private_and_loopback_redirect_targets_are_allowed_with_explicit_opt_in() {
    let cases = restricted_redirect_locations();
    let mut locations: Vec<String> = cases.iter().map(|(_, loc)| loc.clone()).collect();
    let metadata_idx = locations.len();
    locations.push("http://169.254.169.254/latest/meta-data/".to_owned());
    let rig = build_rig(0x0219_0002, locations).await;
    let client = rig
        .client("ssrf-opt-in")
        .with_ssrf_policy(HttpSsrfPolicy::AllowPrivateNetworks);

    let mut expected_hits = 0_usize;
    for (idx, (label, location)) in cases.iter().enumerate() {
        let res = client.get(format!("http://{PUBLIC_ORIGIN}/r/{idx}")).await;
        // These targets have a live plain-HTTP listener in the rig and must be fully served.
        let has_listener = matches!(
            *label,
            "RFC 1918 10/8 literal"
                | "RFC 1918 192.168/16 literal"
                | "IPv6 loopback literal"
                | "hostname resolving to a private address"
        );
        if has_listener {
            match &res {
                Ok(resp) => {
                    assert_eq!(resp.status, 200, "{label}");
                    assert_eq!(resp.body, PRIVATE_BODY.as_bytes(), "{label}");
                    assert_eq!(&resp.final_url, location, "{label}");
                }
                Err(e) => panic!("{label}: must be served with the opt-in, got {e}"),
            }
            expected_hits = expected_hits.saturating_add(1);
        } else if let Err(NetError::PolicyRejected(msg)) = &res {
            // No listener / TLS in the rig for this one: any transport-level failure is fine,
            // but it must not be the SSRF policy that stopped it.
            assert!(
                !msg.contains("SSRF"),
                "{label}: opt-in must lift the SSRF refusal, got: {msg}"
            );
        }
    }
    // `rebind.example.com` dials its first (public) address, and the HTTPS loopback case opens
    // a socket before TLS fails, so only a lower bound is exact here.
    assert!(
        rig.hits() >= expected_hits,
        "expected at least {expected_hits} private hits, saw {}",
        rig.hits()
    );

    // Link-local / cloud-metadata stays refused even with the opt-in.
    let res = client
        .get(format!("http://{PUBLIC_ORIGIN}/r/{metadata_idx}"))
        .await;
    assert_ssrf_rejected("metadata address with opt-in", &res);
}

#[tokio::test]
async fn pooled_socket_is_pinned_to_the_validated_address_across_dns_changes() {
    let rig = build_rig(0x0219_0003, Vec::new()).await;
    rig.harness
        .add_dns_record("flip.example.com", vec![IpAddr::V4(PUBLIC_ORIGIN)]);
    let client = rig.client("ssrf-pin");

    let first = client.get("http://flip.example.com/public").await;
    assert!(
        matches!(&first, Ok(resp) if resp.status == 200),
        "first request resolves to the public origin: {first:?}"
    );
    assert_eq!(
        client.pool_idle_count(),
        1,
        "keep-alive socket must be pooled"
    );

    // DNS rebinding: the same name now answers with a private address. The request must be
    // re-validated and refused, not silently served over (or re-dialed for) the pooled socket.
    rig.harness
        .add_dns_record("flip.example.com", vec![IpAddr::V4(LAN_A)]);
    let second = client.get("http://flip.example.com/public").await;
    assert_ssrf_rejected("rebound hostname", &second);
    assert_eq!(rig.hits(), 0);
}

#[tokio::test]
async fn dial_validated_target_falls_back_after_per_target_connect_timeout() {
    const DEAD_ORIGIN: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 250);

    struct StallingFirstIpTransport {
        inner: Arc<dyn NetTransport>,
        dead_ip: IpAddr,
        counting_dns: CountingDns,
    }

    struct CountingDns {
        inner: Arc<dyn NetTransport>,
        calls: Arc<AtomicUsize>,
    }

    impl DnsResolver for CountingDns {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            family: AddressFamilyPolicy,
        ) -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.dns().resolve(host, family)
        }
    }

    impl NetTransport for StallingFirstIpTransport {
        fn policy(&self) -> &CompartmentPolicy {
            self.inner.policy()
        }
        fn is_compartment_ready(&self) -> bool {
            self.inner.is_compartment_ready()
        }
        fn connect_tcp(
            &self,
            target: TargetEndpoint,
        ) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>> {
            let dead = self.dead_ip;
            let inner = Arc::clone(&self.inner);
            Box::pin(async move {
                if let TargetEndpoint::SocketAddr(sa) = target
                    && sa.ip() == dead
                {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return Err(NetError::TimedOut);
                }
                inner.connect_tcp(target).await
            })
        }
        fn listen_tcp(
            &self,
            bind_port: u16,
        ) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>> {
            self.inner.listen_tcp(bind_port)
        }
        fn bind_udp(
            &self,
            bind_port: u16,
        ) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>> {
            self.inner.bind_udp(bind_port)
        }
        fn dns(&self) -> &dyn DnsResolver {
            &self.counting_dns
        }
    }

    let rig = build_rig(0x0219_0004, Vec::new()).await;
    rig.harness.add_dns_record(
        "multi.example.com",
        vec![IpAddr::V4(DEAD_ORIGIN), IpAddr::V4(PUBLIC_ORIGIN)],
    );

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let wrapped: Arc<dyn NetTransport> = Arc::new(StallingFirstIpTransport {
        inner: Arc::clone(&rig.transport),
        dead_ip: IpAddr::V4(DEAD_ORIGIN),
        counting_dns: CountingDns {
            inner: Arc::clone(&rig.transport),
            calls: Arc::clone(&dns_calls),
        },
    });

    // Request budget is 600ms, while DEAD_ORIGIN stalls for 5s; per-target sub-timeout (~200ms)
    // must fail over to PUBLIC_ORIGIN within the 600ms budget.
    let client = CompartmentHttpClient::new(
        wrapped,
        empty_tls(),
        PrivacyPolicy::default(),
        "failover-scope",
    )
    .with_timeout_ms(600);

    let res = client.get("http://multi.example.com/public").await;
    match res {
        Ok(resp) => {
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, PUBLIC_BODY.as_bytes());
        }
        Err(e) => panic!("HTTP dial must fall back to second IP within budget: {e}"),
    }

    // With explicit DNS TTL cache enabled, repeated HTTP calls reuse the cached resolution
    // until clear_pool() is invoked.
    let cached_client = CompartmentHttpClient::new(
        Arc::new(StallingFirstIpTransport {
            inner: Arc::clone(&rig.transport),
            dead_ip: IpAddr::V4(DEAD_ORIGIN),
            counting_dns: CountingDns {
                inner: Arc::clone(&rig.transport),
                calls: Arc::clone(&dns_calls),
            },
        }),
        empty_tls(),
        PrivacyPolicy::default(),
        "dns-cache-scope",
    )
    .with_timeout_ms(1_500)
    .with_dns_cache_ttl(Duration::from_secs(30));

    let before = dns_calls.load(Ordering::SeqCst);
    assert!(
        cached_client
            .get("http://cdn.example.com/public")
            .await
            .is_ok()
    );
    assert!(
        cached_client
            .get("http://cdn.example.com/public")
            .await
            .is_ok()
    );
    assert_eq!(
        dns_calls.load(Ordering::SeqCst),
        before.saturating_add(1),
        "second HTTP request must reuse bounded DNS TTL cache"
    );

    cached_client.clear_pool();
    assert!(
        cached_client
            .get("http://cdn.example.com/public")
            .await
            .is_ok()
    );
    assert_eq!(
        dns_calls.load(Ordering::SeqCst),
        before.saturating_add(2),
        "clear_pool() must invalidate cached DNS entries"
    );
}
