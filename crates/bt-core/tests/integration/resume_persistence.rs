//! Persistence regressions (`bt-core`):
//! - Tracker tiers / web seeds / magnet `tr=`/`ws=` never reach the plaintext
//!   `torrent_extras:{id}` record on persistent stores; they live in an info-hash-bound,
//!   versioned vault payload (`TorrentSecretsRecord`).
//! - Removing a torrent deletes its vault secret; every persist either rewrites the secret or
//!   deletes it, so a reused torrent id can never inherit a previous torrent's trackers.
//! - A remove's deletes are ordered ahead of a same-id re-add's writes.
//! - The in-memory metainfo is shed only after `torrent_info:{id}` was durably written; a failed
//!   write keeps the bytes and is retried.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bt_bencode::BencodeValue;
use bt_core::swarm::{TORRENT_SECRETS_RECORD_VERSION, TorrentSecretsRecord};
use bt_core::{
    CoreError, SessionConfig, SessionHandle, SessionOptions, SessionSupervisor, TorrentExtrasRecord,
};
use bt_disk::{BtDiskEngine, DiskConfig, SimStorageBackend, StorageBackend};
use bt_metainfo::{
    InfoHashSet, InfoHashV1, InfoHashV2, TorrentId, TorrentMetainfo, parse_magnet_uri,
    parse_torrent,
};
use bt_net::{CompartmentPolicy, DnsPolicy, SimNetHarness, StrictTlsConfig};
use bt_sim::{BoxFuture, Clock, SimClock, SimDisk, SimDiskConfig, VirtualStorage as _};
use bt_state::{StateError, StateStore, TorrentResumeRecord};
use bt_wire::MsePolicy;
use parking_lot::Mutex;
use sha1::{Digest as _, Sha1};

const PASSKEY: &str = "TEST_PASSKEY_a1b2c3d4e5";
const WS_TOKEN: &str = "TEST_WEBSEED_TOKEN_f6g7h8";
const SAVE_ROOT: &str = "/test-downloads";

/// Persistent (non-ephemeral) in-memory [`StateStore`] double with fault / delay injection.
#[derive(Default)]
struct MemState {
    meta: Mutex<HashMap<String, Vec<u8>>>,
    secrets: Mutex<HashMap<String, Vec<u8>>>,
    resume: Mutex<HashMap<u64, TorrentResumeRecord>>,
    /// When `false`, `delete_secret` reports "unsupported" like the trait default.
    supports_secret_delete: bool,
    /// Number of upcoming `save_meta("torrent_info:*")` calls that must fail.
    info_saves_to_fail: Mutex<u32>,
    info_save_attempts: AtomicU32,
    info_loads: AtomicU32,
    /// Real-time delay applied inside `delete_meta` before the row is removed (slow store).
    delete_meta_delay_ms: u64,
}

impl MemState {
    fn with_secret_delete() -> Self {
        Self {
            supports_secret_delete: true,
            ..Self::default()
        }
    }

    fn meta_of(&self, key: &str) -> Option<Vec<u8>> {
        self.meta.lock().get(key).cloned()
    }

    fn secret_of(&self, key: &str) -> Option<Vec<u8>> {
        self.secrets.lock().get(key).cloned()
    }
}

impl StateStore for MemState {
    fn is_ephemeral(&self) -> bool {
        false
    }

    fn save_torrent(&self, record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>> {
        let rec = record.clone();
        Box::pin(async move {
            self.resume.lock().insert(rec.id.0, rec);
            Ok(())
        })
    }

    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>> {
        Box::pin(async move { Ok(self.resume.lock().values().cloned().collect()) })
    }

    fn remove_torrent(&self, id: TorrentId) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async move {
            self.resume.lock().remove(&id.0);
            Ok(())
        })
    }

    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>> {
        Box::pin(async { Ok(()) })
    }

    fn store_secret<'a>(
        &'a self,
        key: &'a str,
        secret: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            self.secrets.lock().insert(key.to_owned(), secret.to_vec());
            Ok(())
        })
    }

    fn load_secret<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move { Ok(self.secrets.lock().get(key).cloned()) })
    }

    fn delete_secret<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            if !self.supports_secret_delete {
                return Err(StateError::DbError("unsupported".to_owned()));
            }
            self.secrets.lock().remove(key);
            Ok(())
        })
    }

    fn list_secret_keys(&self) -> BoxFuture<'_, Result<Vec<String>, StateError>> {
        Box::pin(async move { Ok(self.secrets.lock().keys().cloned().collect()) })
    }

    fn save_meta<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            if key.starts_with("torrent_info:") {
                self.info_save_attempts.fetch_add(1, Ordering::AcqRel);
                let must_fail = {
                    let mut left = self.info_saves_to_fail.lock();
                    let fail = *left > 0;
                    *left = left.saturating_sub(1);
                    fail
                };
                if must_fail {
                    return Err(StateError::DbError("injected disk-full".to_owned()));
                }
            }
            self.meta.lock().insert(key.to_owned(), value.to_vec());
            Ok(())
        })
    }

    fn load_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> {
        Box::pin(async move {
            if key.starts_with("torrent_info:") {
                self.info_loads.fetch_add(1, Ordering::AcqRel);
            }
            Ok(self.meta.lock().get(key).cloned())
        })
    }

    fn delete_meta<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            if self.delete_meta_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.delete_meta_delay_ms)).await;
            }
            self.meta.lock().remove(key);
            Ok(())
        })
    }
}

fn empty_tls() -> StrictTlsConfig {
    StrictTlsConfig::with_custom_roots(std::iter::empty())
        .unwrap_or_else(|e| panic!("empty TLS init failed: {e}"))
}

/// Builds a one-piece single-file torrent; `seed` makes the payload (and info-hash) unique.
fn build_torrent(
    name: &str,
    seed: u8,
    tracker_url: Option<&str>,
    web_seed_url: Option<&str>,
) -> TorrentMetainfo {
    let payload = vec![seed; 16 * 1024];
    let pieces = Sha1::digest(&payload).to_vec();
    let info = BencodeValue::Dict(BTreeMap::from([
        (
            b"length".to_vec(),
            BencodeValue::Int(i64::try_from(payload.len()).unwrap_or(0)),
        ),
        (
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        ),
        (b"piece length".to_vec(), BencodeValue::Int(16_384)),
        (b"pieces".to_vec(), BencodeValue::Bytes(pieces)),
    ]));
    let mut root: BTreeMap<Vec<u8>, BencodeValue> = BTreeMap::new();
    if let Some(url) = tracker_url {
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(url.as_bytes().to_vec()),
        );
    }
    if let Some(url) = web_seed_url {
        root.insert(
            b"url-list".to_vec(),
            BencodeValue::Bytes(url.as_bytes().to_vec()),
        );
    }
    root.insert(b"info".to_vec(), info);
    parse_torrent(&bt_bencode::encode_value(&BencodeValue::Dict(root)))
        .unwrap_or_else(|e| panic!("parse_torrent failed: {e}"))
}

async fn start_session(
    seed: u64,
    state: Arc<dyn StateStore>,
) -> (SessionHandle, SimClock, SimNetHarness) {
    let harness = SimNetHarness::new(seed);
    let clock = harness.clock();
    harness.add_interface("eth0", vec![IpAddr::V4(Ipv4Addr::new(10, 219, 0, 2))]);
    let transport = Arc::new(harness.transport(
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        "eth0",
        empty_tls(),
    ));
    let clock_dyn: Arc<dyn Clock> = Arc::new(clock.clone());
    let mut sim_disk = SimDisk::new(SimDiskConfig::default(), seed.wrapping_add(7));
    sim_disk.set_mounted(SAVE_ROOT, true);
    let disk = Arc::new(BtDiskEngine::with_backend(
        DiskConfig::default(),
        Arc::new(SimStorageBackend::new(sim_disk)) as Arc<dyn StorageBackend>,
        Arc::clone(&clock_dyn),
    ));
    let mut opts = SessionOptions::new(
        SessionConfig {
            swarm_shards: 2,
            mse_policy: MsePolicy::Disabled,
            ..SessionConfig::default()
        },
        empty_tls(),
    );
    opts.enable_tcp_listener = false;
    opts.enable_utp = false;
    opts.enable_dht = false;
    opts.enable_dht_socket = false;
    opts.rng_seed = Some(seed);
    let session = SessionSupervisor::start(opts, clock_dyn, transport, disk, state)
        .await
        .unwrap_or_else(|e| panic!("SessionSupervisor::start failed: {e}"));
    (session, clock, harness)
}

/// Polls `cond` (real time, up to ~3s) until it holds.
async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..300_u32 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Lets already-spawned background state writes settle.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(80)).await;
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_secret_material_in_plaintext_meta(state: &MemState) {
    for (key, value) in state.meta.lock().iter() {
        for needle in [PASSKEY, WS_TOKEN] {
            assert!(
                !contains_bytes(value, needle.as_bytes()),
                "plaintext app_meta record '{key}' leaks '{needle}'"
            );
        }
    }
}

fn decode_secret(state: &MemState, id: TorrentId) -> Option<TorrentSecretsRecord> {
    state
        .secret_of(&format!("torrent_trackers:{}", id.0))
        .and_then(|bytes| TorrentSecretsRecord::decode(&bytes))
}

#[test]
fn secrets_record_is_bound_to_info_hashes_and_rejects_unbound_or_legacy_payloads() {
    let v1_a = InfoHashV1([0xA1; 20]);
    let v1_b = InfoHashV1([0xB2; 20]);
    let v2_a = InfoHashV2([0xC3; 32]);
    let v2_b = InfoHashV2([0xD4; 32]);
    let tiers = vec![vec![format!(
        "https://t.example/announce?passkey={PASSKEY}"
    )]];
    let seeds = vec![format!("https://ws.example/f?token={WS_TOKEN}")];

    let rec_v1 = TorrentSecretsRecord::bound_to(&InfoHashSet::V1(v1_a), tiers.clone(), seeds);
    assert_eq!(rec_v1.version, TORRENT_SECRETS_RECORD_VERSION);
    assert!(rec_v1.is_bound_to(&InfoHashSet::V1(v1_a)));
    assert!(!rec_v1.is_bound_to(&InfoHashSet::V1(v1_b)));
    // A v1-only record (magnet) still matches the hybrid metadata it later resolves to ...
    assert!(rec_v1.is_bound_to(&InfoHashSet::Hybrid { v1: v1_a, v2: v2_a }));
    // ... but never a torrent it shares no hash with.
    assert!(!rec_v1.is_bound_to(&InfoHashSet::V2(v2_a)));
    assert!(!rec_v1.is_bound_to(&InfoHashSet::Hybrid { v1: v1_b, v2: v2_a }));

    let rec_hybrid = TorrentSecretsRecord::bound_to(
        &InfoHashSet::Hybrid { v1: v1_a, v2: v2_a },
        tiers.clone(),
        Vec::new(),
    );
    assert!(rec_hybrid.is_bound_to(&InfoHashSet::V1(v1_a)));
    assert!(rec_hybrid.is_bound_to(&InfoHashSet::V2(v2_a)));
    // One matching hash is not enough when the other one conflicts.
    assert!(!rec_hybrid.is_bound_to(&InfoHashSet::Hybrid { v1: v1_a, v2: v2_b }));

    // Round trip, and `Debug` never prints URLs.
    let encoded = rec_v1
        .encode()
        .unwrap_or_else(|| panic!("encode must succeed"));
    assert_eq!(TorrentSecretsRecord::decode(&encoded), Some(rec_v1.clone()));
    let dbg = format!("{rec_v1:?}");
    assert!(!dbg.contains(PASSKEY) && !dbg.contains(WS_TOKEN));

    // A legacy bare tier array carries no info-hash binding and must be rejected.
    let legacy = serde_json::to_vec(&tiers).unwrap_or_else(|e| panic!("legacy encode: {e}"));
    assert_eq!(TorrentSecretsRecord::decode(&legacy), None);
    // Unknown version / no info-hash at all / garbage: rejected.
    let future = TorrentSecretsRecord {
        version: TORRENT_SECRETS_RECORD_VERSION.saturating_add(1),
        ..rec_v1.clone()
    };
    assert_eq!(
        TorrentSecretsRecord::decode(&future.encode().unwrap_or_default()),
        None
    );
    let unbound = TorrentSecretsRecord {
        info_hash_v1: None,
        info_hash_v2: None,
        ..rec_v1
    };
    assert_eq!(
        TorrentSecretsRecord::decode(&unbound.encode().unwrap_or_default()),
        None
    );
    assert_eq!(TorrentSecretsRecord::decode(b"not json"), None);
    assert_eq!(TorrentSecretsRecord::decode(b""), None);

    assert!(
        TorrentSecretsRecord::bound_to(&InfoHashSet::V1(v1_a), vec![Vec::new()], Vec::new())
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trackers_and_web_seeds_live_only_in_bound_vault_payload_and_remove_deletes_it() {
    let state = Arc::new(MemState::with_secret_delete());
    let (session, _clock, _harness) =
        start_session(0x0219_0001, Arc::clone(&state) as Arc<dyn StateStore>).await;

    let tracker = format!("https://tracker.private.test/announce?passkey={PASSKEY}");
    let web_seed = format!("https://ws.private.test/payload.bin?token={WS_TOKEN}");
    let meta = build_torrent("resume-a.bin", 0x11, Some(&tracker), Some(&web_seed));
    assert_eq!(meta.web_seeds, vec![web_seed.clone()]);
    let tid = TorrentId(41);
    let mut cfg = session.default_swarm_config();
    cfg.initial_paused = true;
    session
        .add_torrent(tid, SAVE_ROOT, meta.clone(), Vec::new(), Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add_torrent failed: {e}"));

    wait_until("torrent sidecar records persisted", || {
        state.meta_of("torrent_extras:41").is_some()
            && state.meta_of("torrent_info:41").is_some()
            && state.secret_of("torrent_trackers:41").is_some()
    })
    .await;
    settle().await;

    let extras: TorrentExtrasRecord = serde_json::from_slice(
        &state
            .meta_of("torrent_extras:41")
            .unwrap_or_else(|| panic!("extras missing")),
    )
    .unwrap_or_else(|e| panic!("decode extras: {e}"));
    assert!(extras.tracker_tiers.is_empty());
    assert!(extras.web_seeds.is_empty());
    assert_no_secret_material_in_plaintext_meta(&state);

    let secret = decode_secret(&state, tid)
        .unwrap_or_else(|| panic!("vault payload must be a bound TorrentSecretsRecord"));
    assert!(secret.is_bound_to(&meta.info_hashes));
    assert_eq!(secret.tracker_tiers, vec![vec![tracker]]);
    assert_eq!(secret.web_seeds, vec![web_seed]);

    session
        .remove_torrent(tid, false)
        .await
        .unwrap_or_else(|e| panic!("remove_torrent failed: {e}"));
    wait_until("vault secret and sidecar records deleted on remove", || {
        state.secret_of("torrent_trackers:41").is_none()
            && state.meta_of("torrent_extras:41").is_none()
            && state.meta_of("torrent_info:41").is_none()
    })
    .await;

    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn magnet_tracker_and_web_seed_params_never_reach_plaintext_extras() {
    let state = Arc::new(MemState::with_secret_delete());
    let (session, _clock, _harness) =
        start_session(0x0219_0002, Arc::clone(&state) as Arc<dyn StateStore>).await;

    let uri = format!(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=resume-magnet\
         &tr=https%3A%2F%2Ftracker.private.test%2Fannounce%3Fpasskey%3D{PASSKEY}\
         &ws=https%3A%2F%2Fws.private.test%2Ff.bin%3Ftoken%3D{WS_TOKEN}"
    );
    let magnet = parse_magnet_uri(&uri).unwrap_or_else(|e| panic!("parse_magnet_uri: {e}"));
    assert_eq!(magnet.tracker_tiers.len(), 1);
    assert_eq!(magnet.web_seeds.len(), 1);
    let tid = TorrentId(42);
    session
        .add_magnet_paused(tid, SAVE_ROOT, magnet.clone(), None, true)
        .await
        .unwrap_or_else(|e| panic!("add_magnet failed: {e}"));

    wait_until("magnet sidecar records persisted", || {
        state.meta_of("torrent_extras:42").is_some()
            && state.secret_of("torrent_trackers:42").is_some()
    })
    .await;
    settle().await;

    let extras: TorrentExtrasRecord = serde_json::from_slice(
        &state
            .meta_of("torrent_extras:42")
            .unwrap_or_else(|| panic!("extras missing")),
    )
    .unwrap_or_else(|e| panic!("decode extras: {e}"));
    let persisted_uri = extras
        .magnet_uri
        .as_deref()
        .unwrap_or_else(|| panic!("magnet_uri must stay persisted (identity only)"));
    assert!(persisted_uri.contains("urn:btih:0123456789abcdef0123456789abcdef01234567"));
    assert!(
        !persisted_uri.contains("tr=") && !persisted_uri.contains("ws="),
        "persisted magnet must carry no tracker / web-seed parameters: {persisted_uri}"
    );
    assert!(extras.tracker_tiers.is_empty() && extras.web_seeds.is_empty());
    assert_no_secret_material_in_plaintext_meta(&state);

    // The identity-only magnet still parses and the secrets are recoverable from the vault.
    let reparsed =
        parse_magnet_uri(persisted_uri).unwrap_or_else(|e| panic!("reparse magnet: {e}"));
    assert_eq!(reparsed.info_hashes, magnet.info_hashes);
    let secret =
        decode_secret(&state, tid).unwrap_or_else(|| panic!("bound vault payload missing"));
    assert!(secret.is_bound_to(&magnet.info_hashes));
    assert_eq!(secret.tracker_tiers, magnet.tracker_tiers);
    assert_eq!(secret.web_seeds, magnet.web_seeds);

    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persisting_a_trackerless_torrent_deletes_a_stale_secret_under_its_id() {
    for supports_delete in [true, false] {
        let state = Arc::new(MemState {
            supports_secret_delete: supports_delete,
            ..MemState::default()
        });
        // A secret left behind under id 43 by some other torrent (e.g. by an older build that
        // never cleaned up on remove).
        let stale = TorrentSecretsRecord::bound_to(
            &InfoHashSet::V1(InfoHashV1([0x77; 20])),
            vec![vec![format!(
                "https://old.private.test/announce?passkey={PASSKEY}"
            )]],
            Vec::new(),
        );
        state.secrets.lock().insert(
            "torrent_trackers:43".to_owned(),
            stale.encode().unwrap_or_default(),
        );

        let (session, _clock, _harness) =
            start_session(0x0219_0003, Arc::clone(&state) as Arc<dyn StateStore>).await;
        let meta = build_torrent("resume-trackerless.bin", 0x22, None, None);
        let tid = TorrentId(43);
        let mut cfg = session.default_swarm_config();
        cfg.initial_paused = true;
        session
            .add_torrent(tid, SAVE_ROOT, meta.clone(), Vec::new(), Some(cfg))
            .await
            .unwrap_or_else(|e| panic!("add_torrent failed: {e}"));
        wait_until("trackerless torrent persisted", || {
            state.meta_of("torrent_info:43").is_some()
                && state.meta_of("torrent_extras:43").is_some()
        })
        .await;
        settle().await;

        let raw = state.secret_of("torrent_trackers:43");
        if supports_delete {
            assert!(
                raw.is_none(),
                "persisting with nothing to store must delete the stale secret"
            );
        } else {
            // Stores that cannot delete get the stale payload overwritten by an empty one bound
            // to the new torrent.
            let rec = raw
                .as_deref()
                .and_then(TorrentSecretsRecord::decode)
                .unwrap_or_else(|| panic!("expected an empty bound tombstone"));
            assert!(rec.is_empty());
            assert!(rec.is_bound_to(&meta.info_hashes));
        }
        if let Some(bytes) = raw {
            assert!(!contains_bytes(&bytes, PASSKEY.as_bytes()));
        }
        session.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_then_same_id_readd_keeps_the_new_torrents_records_and_drops_the_old_secret() {
    // A slow store: every `delete_meta` takes 150 ms. Unordered deletes spawned by the remove
    // would land after (and destroy) the records written for the torrent re-added under the id.
    let state = Arc::new(MemState {
        supports_secret_delete: true,
        delete_meta_delay_ms: 150,
        ..MemState::default()
    });
    let (session, _clock, _harness) =
        start_session(0x0219_0004, Arc::clone(&state) as Arc<dyn StateStore>).await;
    let tid = TorrentId(44);

    let tracker_a = format!("https://tracker.private.test/announce?passkey={PASSKEY}");
    let meta_a = build_torrent("resume-private-a.bin", 0x33, Some(&tracker_a), None);
    let mut cfg = session.default_swarm_config();
    cfg.initial_paused = true;
    session
        .add_torrent(tid, SAVE_ROOT, meta_a, Vec::new(), Some(cfg.clone()))
        .await
        .unwrap_or_else(|e| panic!("add A failed: {e}"));
    wait_until("torrent A persisted", || {
        state.meta_of("torrent_info:44").is_some()
            && state.meta_of("torrent_extras:44").is_some()
            && state.secret_of("torrent_trackers:44").is_some()
    })
    .await;
    settle().await;

    session
        .remove_torrent(tid, false)
        .await
        .unwrap_or_else(|e| panic!("remove A failed: {e}"));
    // Re-add a tracker-less torrent B under the same id while A's deletes are still in flight.
    let meta_b = build_torrent("resume-public-b.bin", 0x44, None, None);
    session
        .add_torrent(tid, SAVE_ROOT, meta_b.clone(), Vec::new(), Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add B failed: {e}"));

    // Long enough for both delayed deletes plus B's queued writes.
    tokio::time::sleep(Duration::from_millis(900)).await;

    assert_eq!(
        state.meta_of("torrent_info:44").as_deref(),
        Some(meta_b.raw_info_bytes.as_slice()),
        "B's raw info must survive A's remove"
    );
    assert!(
        state.meta_of("torrent_extras:44").is_some(),
        "B's extras must survive A's remove"
    );
    assert!(
        state.secret_of("torrent_trackers:44").is_none(),
        "A's tracker secret must not outlive A under the reused id"
    );
    assert_no_secret_material_in_plaintext_meta(&state);

    session.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metainfo_is_shed_only_after_torrent_info_write_succeeded_and_failures_are_retried() {
    let state = Arc::new(MemState::with_secret_delete());
    *state.info_saves_to_fail.lock() = 2;
    let (session, clock, _harness) =
        start_session(0x0219_0005, Arc::clone(&state) as Arc<dyn StateStore>).await;

    let meta = build_torrent("resume-durable.bin", 0x55, None, None);
    let tid = TorrentId(45);
    let mut cfg = session.default_swarm_config();
    cfg.initial_paused = true;
    session
        .add_torrent(tid, SAVE_ROOT, meta.clone(), Vec::new(), Some(cfg))
        .await
        .unwrap_or_else(|e| panic!("add_torrent failed: {e}"));

    wait_until("first torrent_info write attempted", || {
        state.info_save_attempts.load(Ordering::Acquire) >= 1
    })
    .await;
    settle().await;
    assert!(
        state.meta_of("torrent_info:45").is_none(),
        "the injected failure must have prevented the write"
    );

    // Not shed: the only copy of the metainfo is still in memory, so a web-seed fetch neither
    // has to reload it from the store nor fails with `UnknownTorrent`.
    let fetch = tokio::time::timeout(
        Duration::from_secs(5),
        session.fetch_webseed_piece(tid, "http://127.0.0.1:9/file.bin", 0),
    )
    .await;
    assert!(
        !matches!(fetch, Ok(Err(CoreError::UnknownTorrent(_)))),
        "metainfo must be kept in memory while torrent_info is not durable: {fetch:?}"
    );
    assert_eq!(
        state.info_loads.load(Ordering::Acquire),
        0,
        "unshed metainfo must be served from memory, not reloaded from the store"
    );

    // Drive the capped backoff (1s, 2s, ...) on the simulated clock until a retry succeeds.
    for _ in 0..200_u32 {
        if state.meta_of("torrent_info:45").is_some() {
            break;
        }
        clock.advance_ms(500);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        state.meta_of("torrent_info:45").as_deref(),
        Some(meta.raw_info_bytes.as_slice()),
        "the retry must eventually persist the raw info bytes"
    );
    assert_eq!(
        state.info_save_attempts.load(Ordering::Acquire),
        3,
        "two injected failures + one successful retry"
    );
    settle().await;

    // Now durable => shed in-memory metainfo: the next fetch rehydrates from `torrent_info:{id}`.
    let fetch = tokio::time::timeout(
        Duration::from_secs(5),
        session.fetch_webseed_piece(tid, "http://127.0.0.1:9/file.bin", 0),
    )
    .await;
    assert!(
        !matches!(fetch, Ok(Err(CoreError::UnknownTorrent(_)))),
        "shed metainfo must rehydrate from the durable torrent_info blob: {fetch:?}"
    );
    assert!(
        state.info_loads.load(Ordering::Acquire) >= 1,
        "after a confirmed write the in-memory metainfo must have been shed"
    );

    session.shutdown().await;
}

/// The origin of a torrent's web seeds survives a restart.
///
/// Previously, the origin was kept only in memory and every torrent rebuilt from a
/// resume record as magnet-origin, so a `.torrent` file's own `url-list` would have been
/// refused after the first restart. The origin is now carried in the (plaintext, non-secret)
/// extras record; records without it keep the restrictive magnet-origin default.
#[test]
fn web_seed_origin_round_trips_through_the_persisted_extras_record() {
    let meta = build_torrent(
        "origin.bin",
        0x5A,
        Some("https://tracker.example/announce"),
        Some("https://seed.example/files/"),
    );
    let tid = TorrentId(219);
    let identity = |generation: u64| bt_core::SwarmIdentity {
        id: tid,
        generation,
        local_peer_id: bt_metainfo::PeerId([7_u8; 20]),
        save_path: "/downloads".to_owned(),
    };
    let build =
        |generation: u64, resume: Option<TorrentResumeRecord>, cfg: bt_core::SwarmInitConfig| {
            let (swarm, _effects) = bt_core::TorrentSwarm::from_metainfo(
                identity(generation),
                meta.clone(),
                resume.as_ref(),
                Vec::new(),
                cfg,
                &bt_wire::IpBlocklist::default(),
                1_000,
            )
            .unwrap_or_else(|e| panic!("from_metainfo failed: {e}"));
            swarm
        };
    let resume = || TorrentResumeRecord::new(tid, meta.info_hashes, "/downloads".to_owned(), 1);

    // Added from a `.torrent` file in this session: the web seeds are the torrent's own.
    let fresh = build(1, None, bt_core::SwarmInitConfig::default());
    assert!(!fresh.web_seeds_from_magnet());
    let extras = fresh.build_extras_record();
    assert_eq!(extras.web_seeds_from_magnet, Some(false));

    // Restart: the persisted origin wins over the "rebuilt from a resume record" default.
    let encoded = serde_json::to_vec(&extras).unwrap_or_else(|e| panic!("encode extras: {e}"));
    let decoded: TorrentExtrasRecord =
        serde_json::from_slice(&encoded).unwrap_or_else(|e| panic!("decode extras: {e}"));
    let restored = build(
        2,
        Some(resume()),
        bt_core::SwarmInitConfig {
            initial_web_seeds_from_magnet: decoded.web_seeds_from_magnet,
            ..bt_core::SwarmInitConfig::default()
        },
    );
    assert!(
        !restored.web_seeds_from_magnet(),
        "a .torrent file's own url-list must stay usable after a restart"
    );
    assert_eq!(
        restored.build_extras_record().web_seeds_from_magnet,
        Some(false)
    );

    // A persisted magnet origin is restored as such.
    let restored_magnet = build(
        3,
        Some(resume()),
        bt_core::SwarmInitConfig {
            initial_web_seeds_from_magnet: Some(true),
            ..bt_core::SwarmInitConfig::default()
        },
    );
    assert!(restored_magnet.web_seeds_from_magnet());

    // Records written before the origin was persisted decode to `None`, and a torrent rebuilt
    // from a resume record with an unknown origin is treated as magnet-origin.
    let mut legacy_json: serde_json::Value =
        serde_json::from_slice(&encoded).unwrap_or_else(|e| panic!("decode extras json: {e}"));
    let removed = legacy_json
        .as_object_mut()
        .and_then(|obj| obj.remove("web_seeds_from_magnet"));
    assert!(removed.is_some(), "the origin must be a persisted field");
    let legacy: TorrentExtrasRecord =
        serde_json::from_value(legacy_json).unwrap_or_else(|e| panic!("decode legacy extras: {e}"));
    assert_eq!(legacy.web_seeds_from_magnet, None);
    let restored_legacy = build(
        4,
        Some(resume()),
        bt_core::SwarmInitConfig {
            initial_web_seeds_from_magnet: legacy.web_seeds_from_magnet,
            ..bt_core::SwarmInitConfig::default()
        },
    );
    assert!(restored_legacy.web_seeds_from_magnet());
}
