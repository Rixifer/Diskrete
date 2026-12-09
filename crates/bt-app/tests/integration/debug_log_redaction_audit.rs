//! Security audit regression suite for `bt_app::DebugLogger` redaction wiring.
//!
//! Replays the exact `[core]` / `[net]` / `[api]` / `[daemon]` line shapes emitted by
//! `bt-core::shard`, `bt-core::supervisor`, and `bt-app::daemon` and asserts that tracker
//! passkeys, URL userinfo, HTTP Basic/Bearer credentials, and cookies never reach disk.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use bt_app::DebugLogger;

const PASSKEY: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";

fn unique_log(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u128, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "bt-app-redaction-audit-{tag}-{}-{nonce}.log",
        std::process::id()
    ))
}

fn log_and_read(tag: &str, component: &str, lines: &[String]) -> String {
    let path = unique_log(tag);
    let logger = DebugLogger::open(path.clone(), false)
        .unwrap_or_else(|e| panic!("open debug log failed: {e}"));
    for line in lines {
        logger.log(component, line);
    }
    let contents =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read debug log failed: {e}"));
    let _ = std::fs::remove_file(&path);
    contents
}

#[test]
fn core_tracker_lines_never_leak_passkeys_in_query_path_or_userinfo() {
    let lines = vec![
        format!(
            "tracker announce start id=3 url=https://tracker.example.org/announce?passkey={PASSKEY}"
        ),
        format!("tracker announce start id=3 url=https://tracker.example.org/{PASSKEY}/announce"),
        format!(
            "tracker announce start id=3 url=http://tracker.example.org:2710/announce/{PASSKEY}"
        ),
        format!(
            "tracker announce start id=3 url=udp://tracker.example.org:6969/{PASSKEY}/announce"
        ),
        format!(
            "tracker announce ok id=3 url=https://tracker.example.org/announce.php?torrent_pass={PASSKEY}&uploaded=0 peers=12 interval=1800s"
        ),
        format!(
            "tracker announce err id=3 url=https://t.example.org/announce?authkey={PASSKEY}&info_hash=%aa%bb err=HTTP 403 for \"https://t.example.org/announce?authkey={PASSKEY}&port=6881\""
        ),
        format!(
            "tracker announce err id=3 url=https://user:{PASSKEY}@t.example.org/announce err=timeout"
        ),
    ];
    let out = log_and_read("tracker", "core", &lines);
    assert_eq!(out.lines().count(), lines.len());
    assert!(
        !out.contains(PASSKEY),
        "tracker passkey leaked into debug log:\n{out}"
    );
    assert!(out.contains("tracker.example.org"));
    assert!(out.contains("peers=12 interval=1800s"));
}

#[test]
fn api_and_net_lines_never_leak_http_credentials_or_cookies() {
    let lines = vec![
        "request rejected Authorization: Basic dXNlcjpodW50ZXIy from 192.0.2.4".to_owned(),
        "request rejected Authorization: Bearer btk_live_abcdef0123456789".to_owned(),
        "upstream sent Proxy-Authorization: Basic cHJveHk6c2VjcmV0cHc=".to_owned(),
        "rss fetch Cookie: uid=4411; pass=0a1b2c3d4e5f".to_owned(),
        "rss reply Set-Cookie: session=deadbeefcafef00d; HttpOnly".to_owned(),
        "proxy dial socks5://alice:s3cr3tpw@10.8.0.1:1080 failed".to_owned(),
        r#"config {"remote_password": "correct horse", "api_token":"tok_live_778899"}"#.to_owned(),
        "env BT_API_TOKEN=tok_env_112233 PROXY_PASSWORD=pw_env_445566".to_owned(),
    ];
    let out = log_and_read("http", "api", &lines);
    for secret in [
        "dXNlcjpodW50ZXIy",
        "btk_live_abcdef0123456789",
        "cHJveHk6c2VjcmV0cHc=",
        "0a1b2c3d4e5f",
        "deadbeefcafef00d",
        "s3cr3tpw",
        "correct horse",
        "tok_live_778899",
        "tok_env_112233",
        "pw_env_445566",
    ] {
        assert!(!out.contains(secret), "secret '{secret}' leaked:\n{out}");
    }
}

#[test]
fn hostile_torrent_names_cannot_forge_log_lines() {
    let lines = vec![
        "torrent added id=9 kind=magnet name=\"evil\r\n1700000000000 [daemon] started policy=Clearnet\" trackers=0"
            .to_owned(),
        "event metadata_received id=9 name=\"a\nb\0c\" private=false".to_owned(),
    ];
    let out = log_and_read("inject", "core", &lines);
    assert_eq!(
        out.lines().count(),
        lines.len(),
        "CR/LF/NUL in attacker-controlled names must not create extra log records:\n{out}"
    );
    assert!(out.lines().all(|l| l.contains(" [core] ")));
}

/// Regression for the audit finding that `?pid=`, `?uk=`, `?key=`, `?rsskey=`, `cookie=`,
/// `/<passkey>/announce.php`, and 16-23 char hex path passkeys were written to disk verbatim.
#[test]
fn alternate_private_tracker_credential_spellings_are_redacted() {
    const SHORT_HEX_PASSKEY: &str = "a1b2c3d4e5f6a7b8c9d0";
    let lines = vec![
        format!("tracker announce start id=1 url=https://t.example.org/announce.php?pid={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/announce?uk={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/announce?key={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/{PASSKEY}/announce.php"),
        format!("tracker announce start id=1 url=https://t.example.org/{PASSKEY}/scrape"),
        format!(
            "tracker announce start id=1 url=https://t.example.org/{SHORT_HEX_PASSKEY}/announce"
        ),
        format!("rss cookie={PASSKEY}"),
        format!("webseed GET https://seed.example.org/dl?rsskey={PASSKEY}"),
    ];
    let out = log_and_read("altkeys", "core", &lines);
    assert_eq!(out.lines().count(), lines.len());
    assert!(!out.contains(PASSKEY), "credential leaked:\n{out}");
    assert!(
        !out.contains(SHORT_HEX_PASSKEY),
        "short hex path passkey leaked:\n{out}"
    );

    // Ordinary short path segments before `/announce` must stay readable for debugging.
    let benign = log_and_read(
        "benign",
        "core",
        &["tracker announce start id=1 url=https://t.example.org/tracker/v2/announce".to_owned()],
    );
    assert!(benign.contains("https://t.example.org/tracker/v2/announce"));
}

/// PoC probes (printed, not asserted) for residual privacy exposure reported as open findings.
#[test]
fn poc_probe_redaction_gaps() {
    let lines = vec![
        format!("tracker announce start id=1 url=https://t.example.org/announce.php?pid={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/announce?uk={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/announce?key={PASSKEY}"),
        format!("tracker announce start id=1 url=https://t.example.org/{PASSKEY}/announce.php"),
        format!("tracker announce start id=1 url=https://t.example.org/tracker.php/{PASSKEY}/announce"),
        "tracker announce start id=1 url=https://t.example.org/a1b2c3d4e5f6a7b8c9d0/announce".to_owned(),
        format!("magnet add magnet:?xt=urn:btih:aaaa&tr=https%3A%2F%2Ft.example.org%2Fannounce%3Fpasskey%3D{PASSKEY}"),
        format!("rss cookie={PASSKEY}"),
        format!("tracker announce err id=1 url=wss://t.example.org/{PASSKEY}/announce err=x"),
        format!("webseed GET https://seed.example.org/dl?rsskey={PASSKEY}"),
        "torrent added id=1 kind=metainfo name=\"Some.Private.Title\" save=\"C:\\\\Users\\\\alice\\\\Downloads\""
            .to_owned(),
        "peer connected id=1 peer_key=4 addr=203.0.113.9:51413 transport=Tcp encrypted=true".to_owned(),
    ];
    let out = log_and_read("poc", "core", &lines);
    for l in out.lines() {
        let leaked = l.contains(PASSKEY) || l.contains("a1b2c3d4e5f6a7b8c9d0");
        eprintln!("POC redact leaked={leaked} :: {l}");
    }
}
