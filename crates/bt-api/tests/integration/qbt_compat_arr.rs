//! End-to-end `*arr` (Sonarr / Radarr / Prowlarr / autobrr / cross-seed) fixture suite
//! and security negative-control tests for the opt-in qBittorrent Web API v2 adapter and
//! [`RbacScope::ArrAutomation`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use bt_api::{
    AddTorrentRequest, AuthStore, ControlClient, ControlError, ControlPlaneServer,
    ControlServerConfig, LanHttpsConfig, PasswordRecord, RateLimitConfig, RbacScope,
    SecurityConfig, TrustedProxyHeader,
};
use bt_bencode::BencodeValue;
use bt_core::{SessionConfig, SessionHandle, SessionOptions, SessionSupervisor, SwarmDisk};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend};
use bt_metainfo::{InfoHashSet, parse_torrent};
use bt_net::{CompartmentPolicy, DnsPolicy, NetTransport, SimNetHarness, StrictTlsConfig};
use bt_sim::{Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage};
use bt_state::EphemeralStateStore;
use bt_sys::ipc::LocalIpcEndpoint;
use sha1::{Digest as _, Sha1};

fn must<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(err) => panic!("{msg}: {err}"),
    }
}

fn empty_tls() -> StrictTlsConfig {
    must(StrictTlsConfig::with_custom_roots(Vec::new()), "empty tls")
}

fn make_temp_ipc(tag: &str) -> (PathBuf, LocalIpcEndpoint) {
    let mut raw = [0_u8; 4];
    must(getrandom::fill(&mut raw), "temp dir nonce");
    let id = u32::from_le_bytes(raw);
    let dir = std::env::temp_dir().join(format!("bt-qbt-{tag}-{id:08x}"));
    must(std::fs::create_dir_all(&dir), "mkdir tmp");
    let ep = LocalIpcEndpoint::from_data_dir(&dir);
    (dir, ep)
}

fn build_v1_torrent_with_tracker(
    name: &str,
    seed_byte: u8,
    tracker_url: &str,
) -> (Vec<u8>, String) {
    let payload_len = 16_384_usize;
    let data = vec![seed_byte; payload_len];
    let digest: [u8; 20] = Sha1::digest(&data).into();
    let mut info = BTreeMap::new();
    info.insert(
        b"length".to_vec(),
        BencodeValue::Int(i64::try_from(payload_len).unwrap_or(0)),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16_384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(digest.to_vec()));

    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(tracker_url.as_bytes().to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw = bt_bencode::encode_value(&BencodeValue::Dict(root));
    let meta = must(parse_torrent(&raw), "parse generated torrent");
    let hash_hex = match meta.info_hashes {
        InfoHashSet::V1(v1) | InfoHashSet::Hybrid { v1, .. } => {
            v1.0.iter().map(|b| format!("{b:02x}")).collect()
        }
        InfoHashSet::V2(v2) => v2
            .truncated_v1()
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    };
    (raw, hash_hex)
}

async fn spawn_sim_session(
    harness: &SimNetHarness,
    clock: &Arc<SimClock>,
    iface: &str,
    ip: IpAddr,
    seed: u64,
) -> SessionHandle {
    harness.add_interface(iface, vec![ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: iface.to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        iface,
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed);
    sim_disk.set_mounted("/approved", true);
    sim_disk.set_mounted("/outside", true);
    let backend = Arc::new(SimStorageBackend::new(sim_disk));
    let clock_dyn: Arc<dyn Clock> = Arc::clone(clock) as Arc<dyn Clock>;
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        backend as Arc<dyn bt_disk::StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let state = Arc::new(EphemeralStateStore::new_locked());
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.listen_port = 0;
    opts.enable_dht = false;
    opts.rng_seed = Some(seed);
    must(
        SessionSupervisor::start(
            opts,
            clock_dyn,
            transport,
            disk as Arc<dyn SwarmDisk>,
            state,
        )
        .await,
        "SessionSupervisor::start",
    )
}

fn extract_sid_cookie(set_cookies: &[String]) -> Option<String> {
    for raw in set_cookies {
        if let Some(kv) = raw.split(';').next()
            && let Some((k, v)) = kv.trim().split_once('=')
            && k.trim() == "SID"
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn build_multipart_add(
    boundary: &str,
    fields: &[(&str, &str)],
    filename: &str,
    torrent_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for (k, v) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").as_bytes(),
        );
    }
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"torrents\"; filename=\"{filename}\"\r\n\
             Content-Type: application/x-bittorrent\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(torrent_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

#[tokio::test]
async fn qbt_compat_defaults_off_and_rejects_every_v2_route_with_404() {
    let (tmp_dir, ipc) = make_temp_ipc("off");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA440_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2));
    let session = spawn_sim_session(&harness, &clock, "wg0", ip, 0xA440_0002).await;

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let qbt_pw = must(
        PasswordRecord::hash_off_thread("arr-secret-pass".to_owned(), RbacScope::ArrAutomation)
            .await,
        "hash qbt pw",
    );
    must(auth.set_qbt_password_record("arrbot", qbt_pw), "set qbt");

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    enable_qbt_compat: false,
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );

    let client = ControlClient::for_local_ipc(ipc);
    for (method, path) in [
        ("POST", "/api/v2/auth/login"),
        ("GET", "/api/v2/app/version"),
        ("GET", "/api/v2/torrents/info"),
        ("POST", "/api/v2/torrents/add"),
    ] {
        let resp = must(client.raw_request(method, path, &[], None).await, path);
        assert_eq!(
            resp.status, 404,
            "{method} {path} must fail closed with 404 when disabled"
        );
    }

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn qbt_compat_full_arr_workflow_passkey_redaction_and_zero_privilege_escapes() {
    let (tmp_dir, ipc) = make_temp_ipc("arr");
    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0xA440_1001);
    let lan_ip = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2));
    let session = spawn_sim_session(&harness, &clock, "wg0", lan_ip, 0xA440_1002).await;

    let transport = harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    );
    let lan_port = 8469_u16;
    let lan_listener = must(transport.listen_tcp(lan_port).await, "listen tcp");

    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let admin_pw = must(
        PasswordRecord::hash_off_thread("admin-super-secret".to_owned(), RbacScope::Admin).await,
        "hash admin pw",
    );
    auth.set_password_record(admin_pw);
    let qbt_pw = must(
        PasswordRecord::hash_off_thread(
            "sonarr-radarr-secret".to_owned(),
            RbacScope::ArrAutomation,
        )
        .await,
        "hash qbt pw",
    );
    must(auth.set_qbt_password_record("arrbot", qbt_pw), "set qbt");

    let admin_cred = must(
        auth.mint_credential(RbacScope::Admin, false, None),
        "admin tok",
    );
    let admin_cookie = must(
        auth.mint_credential(RbacScope::Admin, true, None),
        "admin cookie",
    );
    let arr_bearer = must(
        auth.mint_credential(RbacScope::ArrAutomation, false, None),
        "arr bearer",
    );

    let lan_authority = format!("{lan_ip}:{lan_port}");
    let security = SecurityConfig {
        allowed_hosts: vec![lan_authority.clone()],
        allowed_origins: vec![format!("https://{lan_authority}")],
        base_url: None,
        trusted_proxy_cidrs: Vec::new(),
        trusted_proxy_header: TrustedProxyHeader::None,
        approved_save_roots: vec![PathBuf::from("/approved")],
        allow_standard_remote_delete_files: false,
        require_local_ipc_auth: true,
        enable_qbt_compat: true,
        overlay_authorities: Vec::new(),
    };

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&auth),
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security,
                lan_https: Some(LanHttpsConfig {
                    bind_ip: lan_ip,
                    bind_port: lan_port,
                    mdns_hostname: None,
                    compartment_policy: CompartmentPolicy::Clearnet {
                        dns_policy: DnsPolicy::InterfaceDnsOnly,
                    },
                    os_interfaces: None,
                    tls_identity: None,
                }),
                lan_listener_override: Some(lan_listener),
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "start server",
    );
    must(
        server
            .runtime()
            .automation
            .set_default_save_path("/approved/default", None),
        "set default save path",
    );
    let lan_addr = SocketAddr::new(lan_ip, lan_port);
    let tls_id = match server.tls_identity() {
        Some(id) => id,
        None => panic!("expected LAN TLS identity"),
    };
    let pinned_tls = must(tls_id.client_pinned_tls(), "pinned tls");
    let host_hdr = lan_authority;
    let client_transport: Arc<dyn NetTransport> = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "wg0",
        empty_tls(),
    ));

    let anon = ControlClient::for_lan_https(
        client_transport,
        lan_addr,
        lan_addr.ip().to_string(),
        pinned_tls,
    )
    .with_host_header(host_hdr);

    // 1. Unauthenticated /api/v2/torrents/info must return 403 "Forbidden".
    let unauth = must(
        anon.raw_request("GET", "/api/v2/torrents/info", &[], None)
            .await,
        "unauth v2",
    );
    assert_eq!(unauth.status, 403);
    assert_eq!(String::from_utf8_lossy(&unauth.body), "Forbidden");

    // 2. Admin password and invalid password must NOT log in via /api/v2/auth/login.
    for (u, p) in [("arrbot", "wrong-pw"), ("arrbot", "admin-super-secret")] {
        let form = format!("username={u}&password={p}");
        let resp = must(
            anon.raw_request(
                "POST",
                "/api/v2/auth/login",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(form.as_bytes()),
            )
            .await,
            "bad qbt login",
        );
        assert_eq!(resp.status, 200);
        assert_eq!(String::from_utf8_lossy(&resp.body), "Fails.");
        assert!(extract_sid_cookie(&resp.set_cookies).is_none());
    }

    // 3. Valid qBt login returns 200 "Ok." + HttpOnly SameSite=Strict Secure SID cookie.
    let login_resp = must(
        anon.raw_request(
            "POST",
            "/api/v2/auth/login",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(b"username=arrbot&password=sonarr-radarr-secret"),
        )
        .await,
        "valid qbt login",
    );
    assert_eq!(login_resp.status, 200);
    assert_eq!(String::from_utf8_lossy(&login_resp.body), "Ok.");
    let sid_raw_cookie = login_resp
        .set_cookies
        .iter()
        .find(|c| c.starts_with("SID="))
        .cloned()
        .unwrap_or_else(|| panic!("expected Set-Cookie SID=..."));
    assert!(sid_raw_cookie.contains("HttpOnly"));
    assert!(sid_raw_cookie.contains("SameSite=Strict"));
    assert!(sid_raw_cookie.contains("Secure"));
    let sid = extract_sid_cookie(&login_resp.set_cookies)
        .unwrap_or_else(|| panic!("expected non-empty SID"));
    let sid_hdr_val = format!("SID={sid}");

    // 4. App metadata & preferences.
    let ver = must(
        anon.raw_request(
            "GET",
            "/api/v2/app/version",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "app/version",
    );
    assert_eq!(ver.status, 200);
    assert_eq!(String::from_utf8_lossy(&ver.body), "v4.6.5");
    let webapi = must(
        anon.raw_request(
            "GET",
            "/api/v2/app/webapiVersion",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "app/webapiVersion",
    );
    assert_eq!(webapi.status, 200);
    assert_eq!(String::from_utf8_lossy(&webapi.body), "2.9.3");
    let prefs = must(
        anon.raw_request(
            "GET",
            "/api/v2/app/preferences",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "app/preferences",
    );
    let prefs_json: serde_json::Value = must(prefs.json(), "prefs json");
    assert_eq!(
        prefs_json.get("save_path").and_then(|v| v.as_str()),
        Some("/approved/default")
    );

    // 5. Category CRUD (create, list, edit, default savePath within approved root).
    let create_cat = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/createCategory",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(b"category=tv-sonarr&savePath=%2Fapproved%2Ftv"),
        )
        .await,
        "createCategory",
    );
    assert_eq!(create_cat.status, 200);
    let edit_cat = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/editCategory",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(b"category=tv-sonarr&savePath=%2Fapproved%2Ftv-hd"),
        )
        .await,
        "editCategory",
    );
    assert_eq!(edit_cat.status, 200);
    let create_temp_cat = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/createCategory",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(b"category=scratch&savePath="),
        )
        .await,
        "createCategory default savePath",
    );
    assert_eq!(create_temp_cat.status, 200);
    let cats: serde_json::Value = must(
        must(
            anon.raw_request(
                "GET",
                "/api/v2/torrents/categories",
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "categories",
        )
        .json(),
        "categories json",
    );
    assert_eq!(
        cats.get("tv-sonarr")
            .and_then(|c| c.get("savePath"))
            .and_then(|v| v.as_str()),
        Some("/approved/tv-hd")
    );
    assert_eq!(
        cats.get("scratch")
            .and_then(|c| c.get("savePath"))
            .and_then(|v| v.as_str()),
        Some("/approved/default/scratch")
    );

    // 6. Multipart/form-data upload (mixed-case boundary!) with passkeyed private-style tracker.
    let raw_secret_passkey = "superSecretPasskey999";
    let raw_hex_passkey = "0123456789abcdef0123456789abcdef";
    let secret_tracker =
        format!("https://tracker.example/{raw_hex_passkey}/announce?passkey={raw_secret_passkey}");
    let (torrent_bytes, hash_a) =
        build_v1_torrent_with_tracker("Show.S01E01.mkv", 0x42, &secret_tracker);
    let boundary = "----ArrMixedCaseBoundary777XyZ";
    let mp_body = build_multipart_add(
        boundary,
        &[
            ("category", "tv-sonarr"),
            ("tags", "sonarr,hdr"),
            ("paused", "false"),
        ],
        "show.torrent",
        &torrent_bytes,
    );
    let mp_ct = format!("multipart/form-data; boundary={boundary}");
    let add_mp = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/add",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", mp_ct.as_str()),
            ],
            Some(&mp_body),
        )
        .await,
        "multipart torrents/add",
    );
    assert_eq!(add_mp.status, 200);
    assert_eq!(String::from_utf8_lossy(&add_mp.body), "Ok.");

    // 7. Form-urlencoded magnet add with paused/stopped + share limits.
    let hash_b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let add_magnet = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/add",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(
                format!(
                    "urls=magnet%3A%3Fxt%3Durn%3Abtih%3A{hash_b}%26dn%3DMovie.2026\
                     &savepath=%2Fapproved%2Fradarr&paused=true&ratioLimit=2.0&seedingTimeLimit=1440"
                )
                .as_bytes(),
            ),
        )
        .await,
        "magnet torrents/add",
    );
    assert_eq!(add_magnet.status, 200);
    assert_eq!(String::from_utf8_lossy(&add_magnet.body), "Ok.");

    // 8. Query torrents/info, verify passkey redaction & filters.
    let info_all = must(
        anon.raw_request(
            "GET",
            "/api/v2/torrents/info",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "torrents/info",
    );
    let info_text = String::from_utf8_lossy(&info_all.body);
    assert!(
        !info_text.contains(raw_secret_passkey),
        "passkey leaked in info: {info_text}"
    );
    assert!(
        !info_text.contains(raw_hex_passkey),
        "hex passkey leaked in info: {info_text}"
    );
    let info_arr: Vec<serde_json::Value> = must(info_all.json(), "info json");
    assert_eq!(info_arr.len(), 2);

    let info_sonarr: Vec<serde_json::Value> = must(
        must(
            anon.raw_request(
                "GET",
                "/api/v2/torrents/info?category=tv-sonarr&tag=hdr",
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "filtered info",
        )
        .json(),
        "filtered info json",
    );
    assert_eq!(info_sonarr.len(), 1);
    assert_eq!(
        info_sonarr
            .first()
            .and_then(|v| v.get("hash"))
            .and_then(|v| v.as_str()),
        Some(hash_a.as_str())
    );
    assert_eq!(
        info_sonarr
            .first()
            .and_then(|v| v.get("state"))
            .and_then(|v| v.as_str()),
        Some("stalledDL")
    );

    let info_paused: Vec<serde_json::Value> = must(
        must(
            anon.raw_request(
                "GET",
                "/api/v2/torrents/info?filter=paused",
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "paused info",
        )
        .json(),
        "paused info json",
    );
    assert_eq!(info_paused.len(), 1);
    assert_eq!(
        info_paused
            .first()
            .and_then(|v| v.get("hash"))
            .and_then(|v| v.as_str()),
        Some(hash_b)
    );
    assert_eq!(
        info_paused
            .first()
            .and_then(|v| v.get("state"))
            .and_then(|v| v.as_str()),
        Some("pausedDL")
    );

    // 9. properties, files, trackers (verify passkey redaction), and sync/maindata.
    let props_resp = must(
        anon.raw_request(
            "GET",
            &format!("/api/v2/torrents/properties?hash={hash_a}"),
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "properties",
    );
    let props_text = String::from_utf8_lossy(&props_resp.body);
    assert!(!props_text.contains(raw_secret_passkey));
    assert!(!props_text.contains(raw_hex_passkey));
    assert!(props_text.contains("<redacted>"));

    let trackers_resp = must(
        anon.raw_request(
            "GET",
            &format!("/api/v2/torrents/trackers?hash={hash_a}"),
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "trackers",
    );
    let trackers_text = String::from_utf8_lossy(&trackers_resp.body);
    assert!(!trackers_text.contains(raw_secret_passkey));
    assert!(!trackers_text.contains(raw_hex_passkey));
    let trackers_json: Vec<serde_json::Value> = must(trackers_resp.json(), "trackers json");
    assert_eq!(
        trackers_json
            .first()
            .and_then(|t| t.get("url"))
            .and_then(|v| v.as_str()),
        Some("https://tracker.example/<redacted>/announce?passkey=<redacted>")
    );

    let files_json: Vec<serde_json::Value> = must(
        must(
            anon.raw_request(
                "GET",
                &format!("/api/v2/torrents/files?hash={hash_a}"),
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "files",
        )
        .json(),
        "files json",
    );
    assert_eq!(files_json.len(), 1);
    assert_eq!(
        files_json
            .first()
            .and_then(|f| f.get("name"))
            .and_then(|v| v.as_str()),
        Some("Show.S01E01.mkv")
    );

    let maindata: serde_json::Value = must(
        must(
            anon.raw_request(
                "GET",
                "/api/v2/sync/maindata?rid=0",
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "maindata",
        )
        .json(),
        "maindata json",
    );
    assert!(
        maindata
            .get("torrents")
            .and_then(|t| t.get(&hash_a))
            .is_some_and(serde_json::Value::is_object)
    );
    assert!(
        maindata
            .get("categories")
            .and_then(|c| c.get("tv-sonarr"))
            .is_some_and(serde_json::Value::is_object)
    );

    // 10. Tag CRUD, pause/resume/recheck, setCategory, setShareLimits, setLocation, delete.
    for (path, body) in [
        ("/api/v2/torrents/createTags", "tags=cross-seed,verified"),
        (
            "/api/v2/torrents/addTags",
            &format!("hashes={hash_a}&tags=cross-seed"),
        ),
        (
            "/api/v2/torrents/removeTags",
            &format!("hashes={hash_a}&tags=hdr"),
        ),
        (
            "/api/v2/torrents/setShareLimits",
            &format!(
                "hashes={hash_a}&ratioLimit=3.5&seedingTimeLimit=2880&inactiveSeedingTimeLimit=60"
            ),
        ),
        ("/api/v2/torrents/pause", &format!("hashes={hash_a}")),
        ("/api/v2/torrents/resume", &format!("hashes={hash_a}")),
        ("/api/v2/torrents/recheck", &format!("hashes={hash_a}")),
        (
            "/api/v2/torrents/setCategory",
            &format!("hashes={hash_b}&category=tv-sonarr"),
        ),
        (
            "/api/v2/torrents/setLocation",
            &format!("hashes={hash_a}&location=%2Fapproved%2Farchive"),
        ),
    ] {
        let resp = must(
            anon.raw_request(
                "POST",
                path,
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(body.as_bytes()),
            )
            .await,
            path,
        );
        assert_eq!(
            resp.status,
            200,
            "{path} failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }

    let tags_list: Vec<String> = must(
        must(
            anon.raw_request(
                "GET",
                "/api/v2/torrents/tags",
                &[("Cookie", sid_hdr_val.as_str())],
                None,
            )
            .await,
            "tags list",
        )
        .json(),
        "tags json",
    );
    assert!(tags_list.contains(&"cross-seed".to_owned()));
    assert!(tags_list.contains(&"verified".to_owned()));

    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/deleteTags",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(b"tags=verified"),
            )
            .await,
            "deleteTags"
        )
        .status,
        200
    );
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/removeCategories",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(b"categories=scratch"),
            )
            .await,
            "removeCategories"
        )
        .status,
        200
    );

    // ------------------------------------------------------------------
    // Zero-privilege-escape matrix on ArrAutomation
    // ------------------------------------------------------------------

    // A. Cookie isolation: SID rejected on /api/v1/* (401); bt_session Admin cookie rejected on /api/v2/* (403).
    let sid_on_v1 = must(
        anon.raw_request(
            "GET",
            "/api/v1/status",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "sid on v1",
    );
    assert_eq!(sid_on_v1.status, 401);
    let admin_bt_on_v2 = must(
        anon.raw_request(
            "GET",
            "/api/v2/torrents/info",
            &[("Cookie", &format!("bt_session={}", admin_cookie.raw_token))],
            None,
        )
        .await,
        "bt_session on v2",
    );
    assert_eq!(admin_bt_on_v2.status, 403);

    // B. ArrAutomation Bearer token denied (403) across ALL Admin/network/hooks/RSS/watch/schedule/secrets/tokens/QR/shutdown/stream/inspect routes.
    let arr_client = anon.clone().with_bearer_token(&arr_bearer.raw_token);
    for (method, route, body) in [
        ("GET", "/api/v1/admin/network", None),
        ("PUT", "/api/v1/admin/network", Some(b"{}" as &[u8])),
        ("PUT", "/api/v1/admin/hooks", Some(b"[]")),
        ("GET", "/api/v1/automation/hooks", None),
        ("PUT", "/api/v1/automation/hooks", Some(b"[]")),
        ("GET", "/api/v1/automation/rss", None),
        ("PUT", "/api/v1/automation/rss", Some(b"{}")),
        ("GET", "/api/v1/automation/watch-folders", None),
        ("PUT", "/api/v1/automation/watch-folders", Some(b"[]")),
        ("GET", "/api/v1/automation/schedule", None),
        ("PUT", "/api/v1/automation/schedule", Some(b"{}")),
        ("GET", "/api/v1/automation/categories", None),
        ("PUT", "/api/v1/automation/categories", Some(b"[]")),
        ("GET", "/api/v1/diagnostics", None),
        ("GET", "/api/v1/admin/secrets", None),
        ("POST", "/api/v1/admin/secrets", Some(b"{}")),
        ("GET", "/api/v1/auth/tokens", None),
        ("POST", "/api/v1/auth/tokens", Some(b"{}")),
        ("POST", "/api/v1/auth/pair-qr", Some(b"{}")),
        ("POST", "/api/v1/admin/shutdown", Some(b"{}")),
        ("GET", "/api/v1/torrents/1/stream/0", None),
        ("POST", "/api/v1/torrents/1/inspect/0", Some(b"{}")),
    ] {
        let resp = must(
            arr_client.raw_request(method, route, &[], body).await,
            route,
        );
        assert_eq!(
            resp.status, 403,
            "{method} {route} must deny ArrAutomation with 403"
        );
    }

    // C. Save-root confinement escapes must return 403 on add, createCategory, editCategory, setLocation,
    //    AND delete(deleteFiles=true) targeting an Admin-owned torrent outside approved_save_roots.
    let escape_add = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/add",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(b"urls=magnet%3A%3Fxt%3Durn%3Abtih%3Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&savepath=%2Foutside%2Fpwn"),
        )
        .await,
        "escape add",
    );
    assert_eq!(escape_add.status, 403);
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/createCategory",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(b"category=evilcat&savePath=%2Foutside%2Fcat"),
            )
            .await,
            "escape createCategory"
        )
        .status,
        403
    );
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/editCategory",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(b"category=tv-sonarr&savePath=%2Foutside%2Fcat"),
            )
            .await,
            "escape editCategory"
        )
        .status,
        403
    );
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/setLocation",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_a}&location=%2Foutside%2Fmove").as_bytes()),
            )
            .await,
            "escape setLocation"
        )
        .status,
        403
    );

    let admin_client = anon.clone().with_bearer_token(&admin_cred.raw_token);
    let (_, outside_hash) =
        build_v1_torrent_with_tracker("AdminPrivate.iso", 0x99, "https://example.org/announce");
    let outside_added = must(
        admin_client
            .add_torrent(&AddTorrentRequest {
                id: None,
                save_path: "/outside/admin-only".to_owned(),
                magnet: Some(format!(
                    "magnet:?xt=urn:btih:{outside_hash}&dn=AdminPrivate"
                )),
                torrent_base64: None,
                sequential: None,
                paused: Some(true),
                pause_on_metadata: None,
                initial_peers: Vec::new(),
            })
            .await,
        "admin add outside torrent",
    );
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={outside_hash}&deleteFiles=true").as_bytes()),
            )
            .await,
            "escape deleteFiles"
        )
        .status,
        403
    );
    assert_eq!(
        must(
            arr_client
                .raw_request(
                    "DELETE",
                    &format!("/api/v1/torrents/{}?delete_files=true", outside_added.id),
                    &[],
                    None,
                )
                .await,
            "escape v1 delete_files"
        )
        .status,
        403
    );

    // Deleting an approved-root torrent with deleteFiles=true succeeds.
    assert_eq!(
        must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/delete",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                Some(format!("hashes={hash_b}&deleteFiles=true").as_bytes()),
            )
            .await,
            "approved deleteFiles"
        )
        .status,
        200
    );

    // D. HTTP URL SSRF rejection & CSRF Origin/Sec-Fetch-Site/Referer rejection.
    let ssrf_add = must(
        anon.raw_request(
            "POST",
            "/api/v2/torrents/add",
            &[
                ("Cookie", sid_hdr_val.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            Some(b"urls=http%3A%2F%2F127.0.0.1%3A8080%2Fevil.torrent"),
        )
        .await,
        "ssrf url reject",
    );
    assert_eq!(ssrf_add.status, 400);

    for (hdr_k, hdr_v) in [
        ("Origin", "https://evil.example"),
        ("Sec-Fetch-Site", "cross-site"),
        ("Referer", "https://evil.example/pwn"),
        ("Referer", "javascript:alert(1)"),
    ] {
        let csrf = must(
            anon.raw_request(
                "POST",
                "/api/v2/torrents/pause",
                &[
                    ("Cookie", sid_hdr_val.as_str()),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    (hdr_k, hdr_v),
                ],
                Some(format!("hashes={hash_a}").as_bytes()),
            )
            .await,
            "csrf reject",
        );
        assert_eq!(
            csrf.status, 403,
            "{hdr_k}: {hdr_v} must be rejected with 403"
        );
    }

    // E. Logout revokes SID cleanly, and brute-force rate limit returns 403.
    let logout = must(
        anon.raw_request(
            "POST",
            "/api/v2/auth/logout",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "logout",
    );
    assert_eq!(logout.status, 200);
    let post_logout = must(
        anon.raw_request(
            "GET",
            "/api/v2/torrents/info",
            &[("Cookie", sid_hdr_val.as_str())],
            None,
        )
        .await,
        "post-logout v2",
    );
    assert_eq!(post_logout.status, 403);

    // Exhaust default per-IP burst (8) and confirm rate limiter blocks with 403.
    let mut saw_403_ban = false;
    for _ in 0..10 {
        let res = anon
            .raw_request(
                "POST",
                "/api/v2/auth/login",
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(b"username=arrbot&password=bad"),
            )
            .await;
        match res {
            Ok(r) if r.status == 403 => {
                saw_403_ban = true;
                break;
            }
            Ok(_) => {}
            Err(ControlError::Api(bt_api::ApiError::RateLimited)) => {
                saw_403_ban = true;
                break;
            }
            Err(e) => panic!("unexpected rate limit error: {e}"),
        }
    }
    assert!(
        saw_403_ban,
        "expected rate-limiter 403 on login brute force"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m5_m6_m18_qbt_categories_persistence_rollback_and_multi_add_atomicity() {
    use bt_state::StateStore as _;

    struct ToggleQbtFailMetaStore {
        inner: EphemeralStateStore,
        fail_save_meta: std::sync::atomic::AtomicBool,
    }

    impl bt_state::StateStore for ToggleQbtFailMetaStore {
        fn is_ephemeral(&self) -> bool {
            self.inner.is_ephemeral()
        }
        fn save_torrent(
            &self,
            record: &bt_state::TorrentResumeRecord,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.save_torrent(record)
        }
        fn load_all_torrents(
            &self,
        ) -> bt_sim::BoxFuture<'_, Result<Vec<bt_state::TorrentResumeRecord>, bt_state::StateError>>
        {
            self.inner.load_all_torrents()
        }
        fn remove_torrent(
            &self,
            id: bt_metainfo::TorrentId,
        ) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.remove_torrent(id)
        }
        fn checkpoint_flush(&self) -> bt_sim::BoxFuture<'_, Result<(), bt_state::StateError>> {
            self.inner.checkpoint_flush()
        }
        fn store_secret<'a>(
            &'a self,
            key: &'a str,
            secret: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            self.inner.store_secret(key, secret)
        }
        fn load_secret<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
            self.inner.load_secret(key)
        }
        fn save_meta<'a>(
            &'a self,
            key: &'a str,
            value: &'a [u8],
        ) -> bt_sim::BoxFuture<'a, Result<(), bt_state::StateError>> {
            if self
                .fail_save_meta
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Box::pin(async {
                    Err(bt_state::StateError::DbError(
                        "injected qbt save_meta failure".to_owned(),
                    ))
                });
            }
            self.inner.save_meta(key, value)
        }
        fn load_meta<'a>(
            &'a self,
            key: &'a str,
        ) -> bt_sim::BoxFuture<'a, Result<Option<Vec<u8>>, bt_state::StateError>> {
            self.inner.load_meta(key)
        }
    }

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0518_0001);
    let iface_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2));
    harness.add_interface("wg0", vec![iface_ip]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::VpnInterface {
            if_name: "wg0".to_owned(),
            address_family: bt_net::AddressFamilyPolicy::Ipv4Only,
            strict_kill_switch: true,
            suppress_v6_if_v4_only: true,
            dns_policy: DnsPolicy::ProxyRemoteOnly,
        },
        "wg0",
        empty_tls(),
    ));
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), 0x0518_0002);
    sim_disk.set_mounted("/approved", true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig {
            probe_io_uring: false,
            io_threads: 1,
            hash_threads: 1,
            ..DiskConfig::default()
        },
        Arc::new(SimStorageBackend::new(sim_disk)),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let state = Arc::new(ToggleQbtFailMetaStore {
        inner: EphemeralStateStore::new_locked(),
        fail_save_meta: std::sync::atomic::AtomicBool::new(false),
    });
    let mut opts = SessionOptions::new(SessionConfig::default(), empty_tls());
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    let session = must(
        SessionSupervisor::start(
            opts,
            Arc::clone(&clock) as Arc<dyn Clock>,
            transport,
            disk,
            Arc::clone(&state) as Arc<dyn bt_core::StateStore>,
        )
        .await,
        "session start",
    );

    let (tmp_dir, ipc) = make_temp_ipc("qbt_m5_m6_m18");
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));
    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    enable_qbt_compat: true,
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );
    let client = ControlClient::for_local_ipc(ipc);

    // 1. M5: createCategory + editCategory persist "automation_categories".
    assert_eq!(
        must(
            client
                .raw_request(
                    "POST",
                    "/api/v2/torrents/createCategory",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(b"category=radarr&savePath=%2Fapproved%2Fradarr"),
                )
                .await,
            "createCategory"
        )
        .status,
        200
    );
    assert_eq!(
        must(
            client
                .raw_request(
                    "POST",
                    "/api/v2/torrents/editCategory",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(b"category=radarr&savePath=%2Fapproved%2Fradarr2"),
                )
                .await,
            "editCategory"
        )
        .status,
        200
    );
    let cats: Vec<bt_core::CategoryConfig> = must(
        serde_json::from_slice(&must(
            must(state.load_meta("automation_categories").await, "load cats").ok_or("missing cats"),
            "cats bytes",
        )),
        "parse cats",
    );
    assert_eq!(cats.len(), 1);
    assert_eq!(
        cats.first().map(|c| c.save_path.as_str()),
        Some("/approved/radarr2")
    );

    // 2. M6: Failing save_meta returns 500 and rolls back create/edit/removeCategories in memory.
    state
        .fail_save_meta
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        must(
            client
                .raw_request(
                    "POST",
                    "/api/v2/torrents/createCategory",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(b"category=sonarr&savePath=%2Fapproved%2Fsonarr"),
                )
                .await,
            "fail createCategory"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_categories().len(), 1);

    assert_eq!(
        must(
            client
                .raw_request(
                    "POST",
                    "/api/v2/torrents/editCategory",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(b"category=radarr&savePath=%2Fapproved%2Fradarr_bad"),
                )
                .await,
            "fail editCategory"
        )
        .status,
        500
    );
    assert_eq!(
        server
            .runtime()
            .automation()
            .list_categories()
            .first()
            .map(|c| c.save_path.as_str()),
        Some("/approved/radarr2")
    );

    assert_eq!(
        must(
            client
                .raw_request(
                    "POST",
                    "/api/v2/torrents/removeCategories",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(b"categories=radarr"),
                )
                .await,
            "fail removeCategories"
        )
        .status,
        500
    );
    assert_eq!(server.runtime().automation().list_categories().len(), 1);

    // 3. M18: Partial failure in /api/v2/torrents/add (1 valid torrent + 1 invalid torrent)
    //    must reject cleanly and leave ZERO orphaned torrents in session!
    state
        .fail_save_meta
        .store(false, std::sync::atomic::Ordering::Release);
    let (valid_torrent, _) =
        build_v1_torrent_with_tracker("ValidPack.mkv", 0x77, "https://trk.example/announce");
    let boundary = "----qbtM18Boundary";
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"savepath\"\r\n\r\n/approved\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"paused\"\r\n\r\ntrue\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"torrents\"; filename=\"a.torrent\"\r\nContent-Type: application/x-bittorrent\r\n\r\n"
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&valid_torrent);
    mp_body.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"torrents\"; filename=\"bad.torrent\"\r\nContent-Type: application/x-bittorrent\r\n\r\nnot-a-valid-bencode-torrent\r\n--{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let ct_hdr = format!("multipart/form-data; boundary={boundary}");
    let add_resp = must(
        client
            .raw_request(
                "POST",
                "/api/v2/torrents/add",
                &[("Content-Type", ct_hdr.as_str())],
                Some(&mp_body),
            )
            .await,
        "partial multi-add",
    );
    assert_eq!(add_resp.status, 400);
    assert!(
        session.list_torrents().await.is_empty(),
        "failed multi-add must leave zero orphaned torrents in session"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}

#[tokio::test]
async fn l8_qbt_info_pure_v2_magnet_uri_and_bulk_tracker_lookup() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use bt_metainfo::{
        CreateTorrentOptions, TorrentVersion, create_torrent_from_path, parse_magnet_uri,
    };

    let (tmp_dir, ipc) = make_temp_ipc("l8-v2-info");
    let src_dir = tmp_dir.join("src");
    must(std::fs::create_dir_all(&src_dir), "mkdir src");
    must(
        std::fs::write(src_dir.join("pure-v2.bin"), vec![0x5A_u8; 32_768]),
        "write pure-v2",
    );
    must(
        std::fs::write(src_dir.join("hybrid.bin"), vec![0x6B_u8; 32_768]),
        "write hybrid",
    );

    let v2_created = must(
        create_torrent_from_path(
            &src_dir.join("pure-v2.bin"),
            &CreateTorrentOptions {
                version: TorrentVersion::V2,
                piece_length: Some(16_384),
                tracker_tiers: vec![vec![
                    "https://priv.example/announce?passkey=secretv2key999".to_owned(),
                ]],
                hash_threads: Some(1),
                ..CreateTorrentOptions::default()
            },
        ),
        "create v2 torrent",
    );
    let hy_created = must(
        create_torrent_from_path(
            &src_dir.join("hybrid.bin"),
            &CreateTorrentOptions {
                version: TorrentVersion::Hybrid,
                piece_length: Some(16_384),
                tracker_tiers: vec![vec!["https://hy.example/announce".to_owned()]],
                hash_threads: Some(1),
                ..CreateTorrentOptions::default()
            },
        ),
        "create hybrid torrent",
    );
    let (v1_bytes, _) =
        build_v1_torrent_with_tracker("pure-v1.bin", 0x7C, "https://v1.example/announce");

    let clock = Arc::new(SimClock::new());
    let harness = SimNetHarness::new(0x0008_0001);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 88));
    let session = spawn_sim_session(&harness, &clock, "wg0", ip, 0x0008_0002).await;
    let auth = Arc::new(AuthStore::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        RateLimitConfig::default(),
    ));

    let server = must(
        ControlPlaneServer::start(
            session.clone(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            auth,
            ControlServerConfig {
                local_ipc: ipc.clone(),
                security: SecurityConfig {
                    enable_qbt_compat: true,
                    approved_save_roots: vec![PathBuf::from("/approved")],
                    ..SecurityConfig::default()
                },
                lan_https: None,
                lan_listener_override: None,
                snapshot_tick_ms: 50,
            },
        )
        .await,
        "server start",
    );

    let client = ControlClient::for_local_ipc(ipc);
    for (idx, bytes) in [
        (1_u64, v2_created.torrent_bytes),
        (2_u64, hy_created.torrent_bytes),
        (3_u64, v1_bytes),
    ] {
        let req = AddTorrentRequest {
            id: Some(idx),
            torrent_base64: Some(STANDARD.encode(&bytes)),
            save_path: "/approved".to_owned(),
            paused: Some(true),
            ..AddTorrentRequest::default()
        };
        let _ = must(client.add_torrent(&req).await, "add torrent");
    }

    let info_resp = must(
        client
            .raw_request("GET", "/api/v2/torrents/info", &[], None)
            .await,
        "GET /api/v2/torrents/info",
    );
    assert_eq!(info_resp.status, 200);
    let list: Vec<serde_json::Value> = must(info_resp.json(), "parse info list");
    assert_eq!(list.len(), 3);

    let v2_entry = list
        .iter()
        .find(|e| e.get("name").and_then(serde_json::Value::as_str) == Some("pure-v2.bin"))
        .unwrap_or_else(|| panic!("missing pure-v2.bin in {list:?}"));
    let v2_magnet = v2_entry
        .get("magnet_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        v2_magnet.starts_with("magnet:?xt=urn:btmh:1220") && !v2_magnet.contains("urn:btih:"),
        "pure-v2 magnet_uri must emit urn:btmh:1220 without urn:btih:, got: {v2_magnet}"
    );
    assert!(
        parse_magnet_uri(v2_magnet).is_ok(),
        "pure-v2 magnet_uri must parse cleanly: {v2_magnet}"
    );
    assert_eq!(
        v2_entry
            .get("trackers_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    let v2_trk = v2_entry
        .get("tracker")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        !v2_trk.contains("secretv2key999"),
        "tracker URL in /info must redact passkey: {v2_trk}"
    );

    let hy_entry = list
        .iter()
        .find(|e| e.get("name").and_then(serde_json::Value::as_str) == Some("hybrid.bin"))
        .unwrap_or_else(|| panic!("missing hybrid.bin"));
    let hy_magnet = hy_entry
        .get("magnet_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        hy_magnet.contains("urn:btih:") && hy_magnet.contains("urn:btmh:1220"),
        "hybrid magnet_uri must include both v1 and v2 xts: {hy_magnet}"
    );

    let v1_entry = list
        .iter()
        .find(|e| e.get("name").and_then(serde_json::Value::as_str) == Some("pure-v1.bin"))
        .unwrap_or_else(|| panic!("missing pure-v1.bin"));
    let v1_magnet = v1_entry
        .get("magnet_uri")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        v1_magnet.starts_with("magnet:?xt=urn:btih:") && !v1_magnet.contains("urn:btmh:"),
        "pure-v1 magnet_uri must only emit urn:btih:, got: {v1_magnet}"
    );

    server.shutdown().await;
    session.shutdown().await;
    let _ = std::fs::remove_dir_all(tmp_dir);
}
