//! Packaging, Reproducible Release & Signed Release Checker Tests (`bt-app`).

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bt_api::{LanTlsIdentity, hex_encode};
use bt_app::{
    CliCommand, MAX_RELEASE_MANIFEST_BYTES, ReleaseArtifact, ReleaseCheckError,
    ReleaseCheckOptions, ReleaseManifest, SemVer, execute_check_release_cli, parse_cli_args,
    validate_release_url, verify_artifact_bytes, verify_artifact_file, verify_release_from_urls,
    verify_release_offline, verify_signed_manifest_bytes,
};
use bt_net::{
    CompartmentPolicy, DnsPolicy, NetTransport, RustlsServerStream, SimNetHarness, StrictTlsConfig,
    TransportStream,
};
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e}"),
    }
}

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(manifest_dir)
        .to_path_buf()
}

fn read_repo_file(rel: &str) -> String {
    let path = repo_root().join(rel);
    must(
        std::fs::read_to_string(&path),
        &format!("read {}", path.display()),
    )
}

struct TempReleaseDir(PathBuf);

impl TempReleaseDir {
    fn new(tag: &str) -> Self {
        let mut raw = [0_u8; 4];
        let _ = getrandom::fill(&mut raw);
        let id = u32::from_le_bytes(raw);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bt_rel_{tag}_{}_{id:08x}_{nonce}",
            std::process::id()
        ));
        must(std::fs::create_dir_all(&dir), "create temp release dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempReleaseDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_manifest(version: &str, artifact_bytes: &[u8], filename: &str) -> ReleaseManifest {
    let digest: [u8; 32] = Sha256::digest(artifact_bytes).into();
    ReleaseManifest {
        version: version.to_owned(),
        tag: format!("v{version}"),
        published_at: "2026-12-03T00:00:00Z".to_owned(),
        seq: None,
        expires_at: None,
        artifacts: vec![ReleaseArtifact {
            target: "x86_64-unknown-linux-gnu".to_owned(),
            filename: filename.to_owned(),
            sha256: hex_encode(&digest),
            size_bytes: u64::try_from(artifact_bytes.len()).unwrap_or(0),
        }],
    }
}

#[test]
fn systemd_unit_enforces_hardening_and_documents_compartment_flags() {
    let unit = read_repo_file("packaging/systemd/diskreted.service");
    let required_directives = [
        "ProtectSystem=strict",
        "ProtectHome=true",
        "PrivateTmp=true",
        "PrivateDevices=true",
        "NoNewPrivileges=true",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "LockPersonality=true",
        "MemoryDenyWriteExecute=true",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "RestrictNamespaces=true",
        "RestrictRealtime=true",
        "RestrictSUIDSGID=true",
        "SystemCallArchitectures=native",
        "UMask=0077",
        "User=diskrete",
        "Group=diskrete",
        "StateDirectory=diskrete",
        "RuntimeDirectory=diskrete",
        "--compartment-mode",
        "--vpn-interface",
        "--socks5-endpoint",
        "--dns-policy",
    ];
    for directive in required_directives {
        assert!(
            unit.contains(directive),
            "systemd unit missing required directive '{directive}'"
        );
    }
}

/// Linux headless setups require an explicit vault key source until Secret Service support lands.
/// The shipped service unit and container image must supply or document one instead of failing
/// on first start with no guidance.
#[test]
fn packaged_daemon_units_supply_a_vault_key_source() {
    let unit = read_repo_file("packaging/systemd/diskreted.service");
    let load_credential = unit
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("LoadCredential="));
    assert_eq!(
        load_credential,
        Some("LoadCredential=diskrete_vault_passphrase:/etc/diskrete/vault-passphrase"),
        "systemd unit must pass the vault passphrase as the `diskrete_vault_passphrase` credential"
    );
    assert!(
        unit.contains("/etc/diskrete/vault-passphrase")
            && unit.contains("umask 077")
            && unit.contains("/dev/urandom"),
        "systemd unit install steps must create the vault passphrase file owner-only"
    );
    assert!(
        !unit.contains("DISKRETE_ALLOW_UNPROTECTED_VAULT"),
        "the shipped unit must never opt in to an unprotected vault key"
    );

    let df = read_repo_file("packaging/docker/Dockerfile.diskreted");
    assert!(
        df.contains("DISKRETE_VAULT_PASSPHRASE_FILE"),
        "Dockerfile.diskreted must document the required vault key source"
    );
    assert!(
        !df.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.contains("DISKRETE_ALLOW_UNPROTECTED_VAULT")
        }),
        "the container image must never opt in to an unprotected vault key"
    );
}

#[test]
fn dockerfile_and_dockerignore_enforce_minimal_distroless_and_zero_tcp_exposure() {
    let df = read_repo_file("packaging/docker/Dockerfile.diskreted");
    let di = read_repo_file("packaging/docker/.dockerignore");

    assert!(df.contains("FROM "));
    let from_lines: Vec<&str> = df
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| l.to_ascii_uppercase().starts_with("FROM "))
        .collect();
    assert!(
        !from_lines.is_empty(),
        "Dockerfile.diskreted must contain at least one FROM instruction"
    );
    for from_line in from_lines {
        let rest = from_line[5..].trim();
        let image_ref = rest
            .split_whitespace()
            .find(|tok| !tok.starts_with("--"))
            .unwrap_or_else(|| panic!("missing image reference in '{from_line}'"));
        let (_, sha) = image_ref.split_once("@sha256:").unwrap_or_else(|| {
            panic!("Dockerfile FROM image '{image_ref}' must be @sha256-pinned")
        });
        assert!(
            sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "Dockerfile FROM digest '{sha}' in '{image_ref}' must be 64 lowercase hex chars"
        );
    }
    assert!(df.contains("cargo build --locked --release"));
    assert!(df.contains("gcr.io/distroless/static-debian12:nonroot"));
    assert!(df.contains("65532:65532"));
    assert!(df.contains("0700"));
    assert!(df.contains("HEALTHCHECK"));
    assert!(df.contains("diskrete-ctl"));
    assert!(df.contains("diskreted"));
    assert!(
        !df.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.to_ascii_uppercase().starts_with("EXPOSE ")
        }),
        "Dockerfile.diskreted must expose zero default TCP ports"
    );

    for pat in [
        "target/",
        "fuzz/",
        "ui/node_modules/",
        "src-tauri/",
        ".git/",
    ] {
        assert!(
            di.contains(pat),
            ".dockerignore missing exclusion pattern '{pat}'"
        );
    }
}

#[test]
fn ci_and_release_workflows_include_cross_platform_reproducibility_and_sbom_verification() {
    let ci = read_repo_file(".github/workflows/ci.yml");
    for needle in [
        "[ubuntu-latest, windows-latest]",
        "pnpm --dir ui check",
        "smoke:webkit",
        "tauri-cross-os",
        "[windows-latest]",
        "cargo check --manifest-path src-tauri/Cargo.toml --locked",
        "run_netns_leak_test.sh",
        "cargo-deny-action",
        "miri test -p bt-sys",
    ] {
        assert!(ci.contains(needle), "ci.yml missing '{needle}'");
    }

    let rel = read_repo_file(".github/workflows/release.yml");
    for needle in [
        "SOURCE_DATE_EPOCH",
        "DISKRETE_PINNED_RELEASE_PUBKEY_HEX",
        "--locked",
        "--remap-path-prefix",
        "diskreted.exe",
        "diskrete-ctl.exe",
        "diskrete.iss",
        "ISCC_PATH",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "deb",
        "dpkg-deb",
        "rpm",
        "rpm -qlp",
        "appimage",
        "--appimage-extract",
        "diskreted.service",
        "Dockerfile.diskreted",
        "SHA256SUMS",
        "sbom-rust.spdx.json",
        "sbom-ui.spdx.json",
        "release-manifest.json",
        "diskrete-ctl check-release",
        "generate_release_notes.mjs",
        "body_path",
    ] {
        assert!(rel.contains(needle), "release.yml missing '{needle}'");
    }
    assert!(
        !rel.contains("skipping"),
        "release.yml must fail closed and never skip release signing"
    );

    // Every GitHub Action reference across ci.yml and release.yml must be 40-hex SHA-pinned.
    for (name, wf) in [("ci.yml", &ci), ("release.yml", &rel)] {
        for (line_no, line) in wf.lines().enumerate() {
            let trimmed = line.trim();
            let Some(after_uses) = trimmed
                .strip_prefix("- uses:")
                .or_else(|| trimmed.strip_prefix("uses:"))
            else {
                continue;
            };
            let action_ref = after_uses.split('#').next().unwrap_or("").trim();
            let Some((_, sha)) = action_ref.split_once('@') else {
                panic!(
                    "{name}:{}: missing '@' pin in uses '{action_ref}'",
                    line_no.saturating_add(1)
                );
            };
            assert!(
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{name}:{}: action '{action_ref}' must be pinned to a 40-char lowercase hex commit SHA",
                line_no.saturating_add(1)
            );
        }
    }

    let df = read_repo_file("packaging/docker/Dockerfile.diskreted");
    assert!(
        df.contains("ARG DISKRETE_PINNED_RELEASE_PUBKEY_HEX"),
        "Dockerfile.diskreted must wire DISKRETE_PINNED_RELEASE_PUBKEY_HEX"
    );

    let iss = read_repo_file("packaging/windows/diskrete.iss");
    for needle in ["skipifnotsilent", "ShouldAutoRelaunch", "LAUNCHAFTER"] {
        assert!(iss.contains(needle), "diskrete.iss missing '{needle}'");
    }

    let sbom_js = read_repo_file("packaging/scripts/generate_sbom_and_checksums.mjs");
    for needle in [
        "SPDX-2.3",
        "CC0-1.0",
        "cargo",
        "pnpm",
        "SHA256SUMS",
        "sbom-rust.spdx.json",
        "sbom-ui.spdx.json",
        "--verify",
    ] {
        assert!(sbom_js.contains(needle), "SBOM script missing '{needle}'");
    }

    let notes_js = read_repo_file("packaging/scripts/generate_release_notes.mjs");
    for needle in [
        "Technical Details",
        "Experimental preview",
        "<details>",
        "<summary>Technical details</summary>",
        "<summary>Headless server packages &amp; download verification</summary>",
    ] {
        assert!(
            notes_js.contains(needle),
            "release notes script missing '{needle}'"
        );
    }
}

#[test]
fn private_tracker_conformance_report_covers_all_required_sections_and_evidence() {
    let report = read_repo_file("docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md");
    for needle in [
        "-DK0400-",
        "Diskrete/0.4.0",
        "Diskrete 0.4.0",
        "DK04",
        "HMAC",
        "obfuscation",
        "Accept-Encoding: identity",
        "User-Agent",
        "Stealth",
        "event=started",
        "event=completed",
        "event=stopped",
        "MIN_TRACKER_INTERVAL_SECS",
        "min interval",
        "session_uploaded_delta",
        "BEP 12",
        "BEP 15",
        "BEP 41",
        "BEP 27",
        "private=1",
        "DhtEngine::cancel_lookup",
        "SessionPublicTracker",
        "TRK-01",
        "TRK-05",
        "private_tracker_report",
        "ip netns",
        "miri test -p bt-sys",
        "10,453,381",
        "scale_10k_bench",
    ] {
        assert!(
            report.contains(needle),
            "PRIVATE_TRACKER_CONFORMANCE_REPORT.md missing required section/fact '{needle}'"
        );
    }
    for forbidden in [
        "-BT0100-",
        "bt-client/0.1.0",
        "curl/8.0.0",
        "-DK0101-",
        "Diskrete/0.1.1",
        "Diskrete 0.1.1",
        "DK01",
        "-DK0300-",
        "Diskrete/0.3.0",
        "Diskrete 0.3.0",
    ] {
        assert!(
            !report.contains(forbidden),
            "PRIVATE_TRACKER_CONFORMANCE_REPORT.md must not contain stale identity/mimicry string '{forbidden}'"
        );
    }
}

#[test]
fn ed25519_signed_manifest_rejects_tamper_wrong_key_bad_hash_and_downgrade() {
    let signing_key = SigningKey::from_bytes(&[0x42_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let wrong_key = SigningKey::from_bytes(&[0x99_u8; 32]);
    let wrong_pubkey_hex = hex_encode(wrong_key.verifying_key().as_bytes());

    let artifact_bytes = b"diskrete-release-binary-payload-v1.0.0-rc.1";
    let manifest = sample_manifest(
        "1.0.0-rc.1",
        artifact_bytes,
        "diskreted-linux-x86_64.tar.gz",
    );
    let manifest_bytes = must(serde_json::to_vec_pretty(&manifest), "serialize manifest");
    let sig = signing_key.sign(&manifest_bytes).to_bytes();

    // 1. Valid signature verification (raw 64B, 128-hex, and base64)
    let opts = ReleaseCheckOptions {
        current_version: "0.1.0".to_owned(),
        allow_downgrade: false,
        ..ReleaseCheckOptions::default()
    };
    let sig_hex = format!("{}\n", hex_encode(&sig));
    let sig_b64 = format!("{}\n", STANDARD.encode(sig));
    for encoded_sig in [sig.as_slice(), sig_hex.as_bytes(), sig_b64.as_bytes()] {
        let verified = must(
            verify_signed_manifest_bytes(&manifest_bytes, encoded_sig, &pubkey_hex, &opts),
            "valid manifest signature must pass",
        );
        assert_eq!(verified, manifest);
    }

    // 2. Artifact verification (SHA-256 + size_bytes)
    assert!(verify_artifact_bytes(&manifest, None, artifact_bytes).is_ok());
    let mut wrong_hash_bytes = artifact_bytes.to_vec();
    if let Some(first) = wrong_hash_bytes.first_mut() {
        *first ^= 0xFF;
    }
    assert!(matches!(
        verify_artifact_bytes(&manifest, None, &wrong_hash_bytes),
        Err(ReleaseCheckError::ArtifactHashMismatch { .. })
    ));
    let mut wrong_size_bytes = artifact_bytes.to_vec();
    wrong_size_bytes.push(0x00);
    assert!(matches!(
        verify_artifact_bytes(&manifest, None, &wrong_size_bytes),
        Err(ReleaseCheckError::ArtifactSizeMismatch { .. })
    ));

    // 3. Tampered manifest bytes rejected
    let mut tampered = manifest_bytes.clone();
    if let Some(last) = tampered.last_mut() {
        *last = if *last == b'}' { b' ' } else { b'}' };
    }
    assert!(matches!(
        verify_signed_manifest_bytes(&tampered, &sig, &pubkey_hex, &opts),
        Err(ReleaseCheckError::SignatureVerificationFailed)
    ));

    // 4. Wrong Ed25519 public key rejected
    assert!(matches!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig, &wrong_pubkey_hex, &opts),
        Err(ReleaseCheckError::SignatureVerificationFailed)
    ));

    // 5. Signed manifest with malformed 64-hex SHA-256 rejected
    let mut bad_hash_manifest = manifest.clone();
    if let Some(first_art) = bad_hash_manifest.artifacts.first_mut() {
        first_art.sha256 = "not-a-valid-sha256".to_owned();
    }
    let bad_hash_bytes = must(serde_json::to_vec(&bad_hash_manifest), "serialize bad hash");
    let bad_hash_sig = signing_key.sign(&bad_hash_bytes).to_bytes();
    assert!(matches!(
        verify_signed_manifest_bytes(&bad_hash_bytes, &bad_hash_sig, &pubkey_hex, &opts),
        Err(ReleaseCheckError::InvalidManifest(_))
    ));

    // 6. Downgrade rejection (allow_downgrade = false) + SemVer ordering
    assert!(
        SemVer::parse("1.0.0-rc.1").ok() < SemVer::parse("1.0.0").ok(),
        "SemVer pre-release must sort below release"
    );
    let downgrade_opts = ReleaseCheckOptions {
        current_version: "1.0.0".to_owned(),
        allow_downgrade: false,
        ..ReleaseCheckOptions::default()
    };
    assert!(matches!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig, &pubkey_hex, &downgrade_opts),
        Err(ReleaseCheckError::DowngradeRejected { .. })
    ));
    let allow_downgrade_opts = ReleaseCheckOptions {
        current_version: "1.0.0".to_owned(),
        allow_downgrade: true,
        ..ReleaseCheckOptions::default()
    };
    assert!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig, &pubkey_hex, &allow_downgrade_opts)
            .is_ok()
    );
}

#[test]
fn release_url_guard_rejects_plaintext_http_ssrf_and_idna() {
    for insecure in [
        "http://releases.diskrete.example/manifest.json",
        "HTTP://203.0.113.10/manifest.json",
        "ftp://releases.diskrete.example/manifest.json",
        "file:///etc/passwd",
    ] {
        assert!(
            matches!(
                validate_release_url(insecure, false),
                Err(ReleaseCheckError::InsecureScheme(_))
            ),
            "expected InsecureScheme for {insecure}"
        );
    }

    for ssrf in [
        "https://127.0.0.1/manifest.json",
        "https://[::1]/manifest.json",
        "https://[::ffff:127.0.0.1]/manifest.json",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/manifest.json",
        "https://192.168.1.10/manifest.json",
        "https://localhost/manifest.json",
        "https://nas.local/manifest.json",
        "https://xn--evil-9za.example/manifest.json",
    ] {
        assert!(
            validate_release_url(ssrf, false).is_err(),
            "expected SSRF/IDNA rejection for {ssrf}"
        );
    }

    assert!(validate_release_url("https://203.0.113.42/manifest.json", false).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opt_in_https_release_fetch_enforces_compartment_zero_telemetry_and_caps() {
    let harness = SimNetHarness::new(0x1400_516A);
    let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 70, 0, 2));
    let srv_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    harness.add_interface("cli", vec![cli_ip]);
    harness.add_interface("srv", vec![srv_ip]);

    let identity = must(LanTlsIdentity::generate(srv_ip, None), "LanTlsIdentity");
    let client_tls = must(
        StrictTlsConfig::with_pinned_spki_sha256(identity.spki_sha256),
        "pinned TLS",
    );

    let srv_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "srv",
        client_tls.clone(),
    );
    let mut listener = must(srv_tr.listen_tcp(443).await, "HTTPS server listen");

    let signing_key = SigningKey::from_bytes(&[0x73_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let artifact_payload = b"diskrete-v1.0.0-rc.1-artifact";
    let manifest = sample_manifest("1.0.0-rc.1", artifact_payload, "diskrete-linux.tar.gz");
    let manifest_bytes = must(serde_json::to_vec(&manifest), "serialize manifest");
    let sig_bytes = signing_key.sign(&manifest_bytes).to_bytes();

    let captured_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_headers);
    let srv_cfg = Arc::clone(&identity.server_config);
    let manifest_arc = Arc::new(manifest_bytes.clone());
    let sig_arc = Arc::new(sig_bytes.to_vec());

    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = Arc::clone(&srv_cfg);
            let cap = Arc::clone(&cap_clone);
            let m_bytes = Arc::clone(&manifest_arc);
            let s_bytes = Arc::clone(&sig_arc);
            tokio::spawn(async move {
                let Ok(mut tls) = RustlsServerStream::accept(tcp, cfg).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if let Some(s) = tmp.get(..n) {
                        buf.extend_from_slice(s);
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                cap.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(head.clone());
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, body): (&str, Vec<u8>) = if path == "/release-manifest.json" {
                    ("200 OK", (*m_bytes).clone())
                } else if path == "/release-manifest.json.sig" {
                    ("200 OK", (*s_bytes).clone())
                } else if path == "/oversized.json" {
                    ("200 OK", vec![b'x'; MAX_RELEASE_MANIFEST_BYTES + 64])
                } else if path == "/downgrade-http" {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://203.0.113.42/release-manifest.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = tls.write(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                    return;
                } else {
                    ("404 Not Found", Vec::new())
                };

                let mut resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                let _ = tls.write(&resp).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let cli_tr = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "cli",
        client_tls.clone(),
    );
    let opts = ReleaseCheckOptions {
        current_version: "0.1.0".to_owned(),
        allow_downgrade: false,
        ..ReleaseCheckOptions::default()
    };

    let tmp = TempReleaseDir::new("url_fetch");
    let art_path = tmp.path().join("diskrete-linux.tar.gz");
    must(
        std::fs::write(&art_path, artifact_payload),
        "write artifact",
    );

    let report = must(
        verify_release_from_urls(
            &cli_tr,
            &client_tls,
            "https://203.0.113.42/release-manifest.json",
            Some("https://203.0.113.42/release-manifest.json.sig"),
            None,
            &pubkey_hex,
            Some(&art_path),
            None,
            &opts,
        )
        .await,
        "HTTPS signed release verification must pass",
    );
    assert!(report.signature_verified);
    assert!(report.is_newer_than_current);
    assert_eq!(report.version, "1.0.0-rc.1");

    // Verify strictly zero telemetry headers sent!
    {
        let heads = captured_headers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(heads.len(), 2);
        for req_head in heads.iter() {
            let lower = req_head.to_ascii_lowercase();
            assert!(
                !lower.contains("user-agent:"),
                "telemetry User-Agent leaked"
            );
            assert!(!lower.contains("cookie:"), "telemetry Cookie leaked");
            assert!(!lower.contains("authorization:"), "Authorization leaked");
            assert!(!lower.contains("x-"), "unexpected X-* telemetry header");
        }
    }

    // HTTPS -> HTTP downgrade redirect MUST fail closed!
    let downgrade_res = verify_release_from_urls(
        &cli_tr,
        &client_tls,
        "https://203.0.113.42/downgrade-http",
        Some("https://203.0.113.42/release-manifest.json.sig"),
        None,
        &pubkey_hex,
        None,
        None,
        &opts,
    )
    .await;
    assert!(matches!(
        downgrade_res,
        Err(ReleaseCheckError::InsecureScheme(_))
    ));

    // Manifest > 256 KiB MUST fail closed!
    let oversized_res = verify_release_from_urls(
        &cli_tr,
        &client_tls,
        "https://203.0.113.42/oversized.json",
        Some("https://203.0.113.42/release-manifest.json.sig"),
        None,
        &pubkey_hex,
        None,
        None,
        &opts,
    )
    .await;
    assert!(matches!(
        oversized_res,
        Err(ReleaseCheckError::HttpError(_))
    ));

    srv_task.abort();
}

#[tokio::test]
async fn btctl_check_release_cli_offline_roundtrip_and_tamper_rejection() {
    let tmp = TempReleaseDir::new("cli_check");
    let signing_key = SigningKey::from_bytes(&[0x55_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let artifact_bytes = b"reproducible-diskreted-release-archive-bytes";
    let artifact_path = tmp.path().join("diskrete-v1.0.0-rc.1-x86_64.tar.gz");
    must(std::fs::write(&artifact_path, artifact_bytes), "write art");

    let manifest = sample_manifest(
        "1.0.0-rc.1",
        artifact_bytes,
        "diskrete-v1.0.0-rc.1-x86_64.tar.gz",
    );
    let manifest_bytes = must(serde_json::to_vec_pretty(&manifest), "serialize manifest");
    let manifest_path = tmp.path().join("release-manifest.json");
    must(
        std::fs::write(&manifest_path, &manifest_bytes),
        "write manifest",
    );

    let sig_bytes = signing_key.sign(&manifest_bytes).to_bytes();
    let sig_path = tmp.path().join("release-manifest.json.sig");
    must(
        std::fs::write(&sig_path, format!("{}\n", hex_encode(&sig_bytes))),
        "write sig",
    );

    let parsed = must(
        parse_cli_args([
            "--json",
            "check-release",
            "--manifest-file",
            &manifest_path.to_string_lossy(),
            "--sig-file",
            &sig_path.to_string_lossy(),
            "--pubkey-hex",
            &pubkey_hex,
            "--artifact-file",
            &artifact_path.to_string_lossy(),
            "--current-version",
            "0.1.0",
        ]),
        "parse diskrete-ctl check-release",
    );
    assert!(matches!(parsed.command, CliCommand::CheckRelease(_)));

    let output = must(
        execute_check_release_cli(&parsed.command).await,
        "execute diskrete-ctl check-release",
    );
    assert_eq!(
        output
            .json
            .get("signature_verified")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        output
            .json
            .get("is_newer_than_current")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        output
            .json
            .get("verified_artifact")
            .and_then(|a| a.get("filename"))
            .and_then(|v| v.as_str()),
        Some("diskrete-v1.0.0-rc.1-x86_64.tar.gz")
    );

    // Offline verify helper also rejects tampered artifact file!
    must(std::fs::write(&artifact_path, b"corrupted"), "corrupt art");
    let opts = ReleaseCheckOptions::default();
    let offline_err = verify_release_offline(
        &manifest_path,
        &sig_path,
        &pubkey_hex,
        Some(&artifact_path),
        None,
        &opts,
    );
    assert!(matches!(
        offline_err,
        Err(ReleaseCheckError::ArtifactHashMismatch { .. })
            | Err(ReleaseCheckError::ArtifactSizeMismatch { .. })
    ));

    // Also verify direct file verifier returns error on bad path.
    assert!(verify_artifact_file(&manifest, &tmp.path().join("missing.tar.gz"), None).is_err());
}

#[tokio::test]
async fn check_release_hardening_covers_pinned_key_fallback_explicit_compartment_seq_and_expiry() {
    let tmp = TempReleaseDir::new("hardening");
    let signing_key = SigningKey::from_bytes(&[0x66_u8; 32]);
    let pubkey_hex = hex_encode(signing_key.verifying_key().as_bytes());
    let artifact_bytes = b"hardened-release-archive";

    let mut manifest = sample_manifest("1.2.0", artifact_bytes, "diskrete-v1.2.0-x86_64.tar.gz");
    manifest.seq = Some(10);
    manifest.expires_at = Some("2026-12-31T00:00:00Z".to_owned());

    let manifest_bytes = must(serde_json::to_vec_pretty(&manifest), "serialize manifest");
    let manifest_path = tmp.path().join("release-manifest.json");
    must(
        std::fs::write(&manifest_path, &manifest_bytes),
        "write manifest",
    );
    let sig_bytes = signing_key.sign(&manifest_bytes).to_bytes();
    let sig_path = tmp.path().join("release-manifest.json.sig");
    must(
        std::fs::write(&sig_path, format!("{}\n", hex_encode(&sig_bytes))),
        "write sig",
    );

    // 1. Omitting --pubkey-hex fails closed when no pinned root key is configured.
    let no_key_cmd = must(
        parse_cli_args([
            "check-release",
            "--manifest-file",
            &manifest_path.to_string_lossy(),
            "--sig-file",
            &sig_path.to_string_lossy(),
        ]),
        "parse check-release without pubkey",
    );
    let no_key_err = execute_check_release_cli(&no_key_cmd.command)
        .await
        .err()
        .unwrap_or_else(|| panic!("expected missing pinned root key to fail closed"));
    assert!(
        matches!(
            no_key_err,
            bt_app::AppError::ReleaseCheck(ReleaseCheckError::PinnedRootKeyUnconfigured)
        ),
        "unexpected error without pubkey-hex: {no_key_err}"
    );

    // 2. Remote --manifest-url requires an explicit compartment flag at CLI parse time.
    let remote_err = parse_cli_args([
        "check-release",
        "--manifest-url",
        "https://example.invalid/release-manifest.json",
        "--sig-url",
        "https://example.invalid/release-manifest.json.sig",
        "--pubkey-hex",
        &pubkey_hex,
    ])
    .err()
    .unwrap_or_else(|| panic!("expected --manifest-url without compartment to fail"));
    let remote_msg = remote_err.to_string().to_lowercase();
    assert!(
        remote_msg.contains("compartment")
            || remote_msg.contains("vpn")
            || remote_msg.contains("clearnet"),
        "expected explicit compartment error, got: {remote_err}"
    );

    // 3. Monotonic sequence enforcement (`min_seq` and `seq = 0`) + expiry check.
    let valid_opts = ReleaseCheckOptions {
        current_version: "0.1.0".to_owned(),
        min_seq: Some(10),
        now_unix_secs: Some(1_798_675_199), // 2026-12-30T23:59:59Z
        ..ReleaseCheckOptions::default()
    };
    assert!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig_bytes, &pubkey_hex, &valid_opts).is_ok()
    );

    let rollback_opts = ReleaseCheckOptions {
        current_version: "0.1.0".to_owned(),
        min_seq: Some(11),
        now_unix_secs: Some(1_798_675_199),
        ..ReleaseCheckOptions::default()
    };
    assert!(matches!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig_bytes, &pubkey_hex, &rollback_opts),
        Err(ReleaseCheckError::RollbackRejected { .. })
    ));

    let expired_opts = ReleaseCheckOptions {
        current_version: "0.1.0".to_owned(),
        min_seq: Some(10),
        now_unix_secs: Some(1_798_675_201), // 2026-12-31T00:00:01Z
        ..ReleaseCheckOptions::default()
    };
    assert!(matches!(
        verify_signed_manifest_bytes(&manifest_bytes, &sig_bytes, &pubkey_hex, &expired_opts),
        Err(ReleaseCheckError::ManifestExpired { .. })
    ));

    // Zero sequence number is rejected unconditionally.
    let mut zero_seq_manifest = manifest.clone();
    zero_seq_manifest.seq = Some(0);
    let zero_seq_bytes = must(serde_json::to_vec(&zero_seq_manifest), "serialize seq=0");
    let zero_seq_sig = signing_key.sign(&zero_seq_bytes).to_bytes();
    assert!(matches!(
        verify_signed_manifest_bytes(&zero_seq_bytes, &zero_seq_sig, &pubkey_hex, &valid_opts),
        Err(ReleaseCheckError::InvalidManifest(_))
    ));

    // Malformed expires_at timestamp is rejected.
    let mut bad_expiry_manifest = manifest;
    bad_expiry_manifest.expires_at = Some("not-a-timestamp".to_owned());
    let bad_expiry_bytes = must(
        serde_json::to_vec(&bad_expiry_manifest),
        "serialize bad expiry",
    );
    let bad_expiry_sig = signing_key.sign(&bad_expiry_bytes).to_bytes();
    let bad_expiry_err =
        verify_signed_manifest_bytes(&bad_expiry_bytes, &bad_expiry_sig, &pubkey_hex, &valid_opts)
            .err()
            .unwrap_or_else(|| panic!("expected malformed expires_at to fail"));
    assert!(
        bad_expiry_err.to_string().contains("expires_at"),
        "unexpected malformed expires_at error: {bad_expiry_err}"
    );
}

#[test]
fn windows_inno_setup_script_and_branding_pngs_are_valid() {
    let raw_conf = read_repo_file("src-tauri/tauri.conf.json");
    let conf: serde_json::Value = must(serde_json::from_str(&raw_conf), "parse tauri.conf.json");
    assert!(
        conf.get("bundle")
            .and_then(|b| b.get("windows"))
            .and_then(|w| w.get("nsis"))
            .is_none(),
        "stale bundle.windows.nsis block must not remain in src-tauri/tauri.conf.json"
    );
    assert!(
        !raw_conf.contains("nsis-"),
        "stale nsis bitmap reference must not remain in src-tauri/tauri.conf.json"
    );

    let iss = read_repo_file("packaging/windows/diskrete.iss");
    for needle in [
        "WizardStyle=modern dynamic",
        "WizardImageFile=wizard-sidebar-light.png",
        "WizardImageFileDynamicDark=wizard-sidebar-dark.png",
        "WizardSmallImageFile=wizard-small.png",
        "WizardSmallImageFileDynamicDark=wizard-small.png",
        "SetupIconFile=",
        "PrivilegesRequired=lowest",
        "Flags: nowait postinstall skipifsilent",
        "diskrete-desktop.exe",
        "diskreted.exe",
        "diskrete-ctl.exe",
        ".torrent",
        "magnet",
        "OutputBaseFilename=Diskrete_{#MyAppVersion}_x64-setup",
    ] {
        assert!(
            iss.contains(needle),
            "packaging/windows/diskrete.iss missing '{needle}'"
        );
    }

    let check_rgba_png = |rel: &str, expected_w: u32, expected_h: u32| {
        let path = repo_root().join(rel);
        let bytes = must(std::fs::read(&path), &format!("read {}", path.display()));
        assert!(bytes.len() >= 33, "PNG too short: {}", path.display());
        assert_eq!(
            bytes.get(0..8),
            Some([0x89_u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A].as_slice()),
            "invalid PNG signature for {rel}"
        );
        assert_eq!(
            bytes.get(12..16),
            Some(b"IHDR".as_slice()),
            "missing IHDR chunk for {rel}"
        );
        let w_bytes: [u8; 4] = must(bytes.get(16..20).ok_or("png w"), "png w")
            .try_into()
            .unwrap_or([0; 4]);
        let h_bytes: [u8; 4] = must(bytes.get(20..24).ok_or("png h"), "png h")
            .try_into()
            .unwrap_or([0; 4]);
        assert_eq!(
            u32::from_be_bytes(w_bytes),
            expected_w,
            "width mismatch for {rel}"
        );
        assert_eq!(
            u32::from_be_bytes(h_bytes),
            expected_h,
            "height mismatch for {rel}"
        );
        assert_eq!(
            bytes.get(24).copied(),
            Some(8),
            "expected 8-bit PNG depth for {rel}"
        );
        assert_eq!(
            bytes.get(25).copied(),
            Some(6),
            "expected RGBA PNG color type for {rel}"
        );
    };

    check_rgba_png("packaging/windows/wizard-sidebar-light.png", 328, 628);
    check_rgba_png("packaging/windows/wizard-sidebar-dark.png", 328, 628);
    check_rgba_png("packaging/windows/wizard-small.png", 110, 110);
}

#[test]
fn dependabot_config_covers_all_ecosystems_with_seven_day_cooldown() {
    let cfg = read_repo_file(".github/dependabot.yml");
    assert!(
        cfg.contains("version: 2"),
        "dependabot.yml missing version: 2"
    );
    for needle in [
        "package-ecosystem: \"cargo\"",
        "package-ecosystem: \"npm\"",
        "package-ecosystem: \"docker\"",
        "package-ecosystem: \"github-actions\"",
        "directory: \"/\"",
        "directory: \"/src-tauri\"",
        "directory: \"/tools/diskrete-wfp-helper\"",
        "directory: \"/fuzz\"",
        "directory: \"/ui\"",
        "directory: \"/packaging/docker\"",
        "\"mythos:skip\"",
    ] {
        assert!(
            cfg.contains(needle),
            ".github/dependabot.yml missing '{needle}'"
        );
    }
    let cooldown_count = cfg.matches("default-days: 7").count();
    assert!(
        cooldown_count >= 7,
        "expected at least 7 'default-days: 7' cooldown entries in .github/dependabot.yml, found {cooldown_count}"
    );
}
