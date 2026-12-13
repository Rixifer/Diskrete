# Workspace Architecture & API Contracts (`CONTRACTS.md`)

> **Rule**: Public traits, ID/error enums, `NetworkCompartment` capabilities, `bt-disk` job contracts, `bt-sim` harness traits, and `bt-api` schemas defined here form the workspace contract. Any breaking change requires updating this file and verifying the full workspace compiles and passes tests.

## Overview

Diskrete is organized as a 14-crate Rust workspace (`crates/bt-*`), an isolated Tauri v2 desktop shell (`src-tauri/`), a shared React + TypeScript web UI and Phone Remote PWA (`ui/`), and a standalone Windows Filtering Platform helper (`tools/diskrete-wfp-helper`). All workspace `unsafe` code is isolated to `crates/bt-sys` (with `#![forbid(unsafe_code)]` enforced on the other 13 workspace crates and `src-tauri`, and `#![deny(clippy::undocumented_unsafe_blocks)]` enforced on `crates/bt-sys` and `tools/diskrete-wfp-helper`). All OS/Tokio networking is isolated to `crates/bt-net` via [`clippy.toml`](clippy.toml).

---

## 1. Core Domain Identifiers, Time & Simulation (`bt-metainfo` / `bt-sim` / `bt-bencode`)

### 1.1 Identifiers (`bt-metainfo`, re-exported by `bt-core`)
```rust
pub struct TorrentId(pub u64);
pub struct InfoHashV1(pub [u8; 20]);
pub struct InfoHashV2(pub [u8; 32]); // `truncated_v1()` returns first 20 bytes
pub enum InfoHashSet {
    V1(InfoHashV1),
    V2(InfoHashV2),
    Hybrid { v1: InfoHashV1, v2: InfoHashV2 },
}
pub struct PeerId(pub [u8; 20]);
```

### 1.2 Shared Errors (`bt-bencode`, `bt-metainfo`, `bt-core`)
- `BencodeError`: `UnexpectedEof`, `InvalidSyntax { offset }`, `DepthLimitExceeded { limit }`, `TokenLimitExceeded { limit }`, `InputTooLarge { limit }`, `IntegerOverflow`, `NonCanonicalInteger`, `NonCanonicalStringLength`, `UnsortedDictKeys`, `DuplicateDictKey`, `TrailingBytes`.
- `MetainfoError`: `Bencode(BencodeError)`, `InvalidInfoDict`, `InvalidV2Layout(String)`, `InvalidMagnet(String)`, `UnsafePath(String)`, `PathDepthExceeded { limit }`.
- `CoreError`: `Net(NetError)`, `Disk(DiskError)`, `State(StateError)`, `Metainfo(MetainfoError)`, `Wire(WireError)`, `Tracker(TrackerError)`, `Dht(DhtError)`, `DuplicateTorrent(TorrentId)`, `UnknownTorrent(TorrentId)`.

### 1.3 Monotonic Clock & Deterministic PRNG (`bt-sim`, re-exported by `bt-core`)
```rust
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
    fn now_us(&self) -> u64;
    fn sleep_ms(&self, duration_ms: u64) -> BoxFuture<'_, ()>;
    fn sleep_until_ms(&self, deadline_ms: u64) -> BoxFuture<'_, ()>;
    fn sleep_until_us(&self, deadline_us: u64) -> BoxFuture<'_, ()>;
}

pub trait DeterministicRng: Send {
    fn next_u64(&mut self) -> u64;
    fn next_u32(&mut self) -> u32;
    fn next_f64(&mut self) -> f64;
    fn fill_bytes(&mut self, dest: &mut [u8]);
    fn gen_range_u64(&mut self, upper_exclusive: u64) -> u64;
    fn gen_bool(&mut self, probability: f64) -> bool;
}
```
- Virtual implementations in `bt-sim`: `SimClock`, `SystemClock`, `SimRng`, `SimNetwork` (`QueueModel::{TailDrop, Bufferbloat}`, `LinkConfig`, `SendOutcome`, `DropReason`), `SimDisk` / `VirtualStorage` (`SimDiskError`, `SimDiskFault`, `SimDiskConfig`, `SimDiskStats`).

### 1.4 Bencode & Metainfo (`bt-bencode` / `bt-metainfo`)
- **`bt-bencode`**:
  - `DecodeLimits::{new, dht, with_max_depth, with_max_tokens, with_max_bytes}`
  - `decode`, `decode_prefix`, `BencodeDoc`, `BencodeKind`, `BencodeRef` (`data_section`, `span`, `kind`, `as_int`, `as_bytes`, `as_str`, `as_list`, `as_dict`, `validate_strict_canonical`, `to_owned_value`), `BencodeList`, `BencodeDict` (`get`, `get_unique`, `get_str`, `get_int`, `get_bytes`, `get_utf8`, `get_list`, `get_dict`)
  - `BencodeValue`, `encode_value`, `encode_value_into`, `encode_dict`, `encode_int`, `encode_bytes`
- **`bt-metainfo`**:
  - `TorrentVersion::{V1, V2, Hybrid}`, `FileEntry`, `PieceSpan::{FileSlice, VirtualZeroPad}`, `TorrentMetainfo` (`piece_count`, `real_files`, `v1_piece_spans`)
  - `parse_torrent`, `parse_torrent_with_limits`, `parse_info_bytes`, `parse_info_bytes_with_limits`, `sanitize_tracker_url`, `sanitize_http_url`
  - `MagnetUri`, `MAX_SO_INDEX = 100_000`, `parse_magnet_uri`, `make_magnet_uri`, `make_magnet_from_metainfo`
  - `MAX_PATH_DEPTH = 100`, `MAX_COMPONENT_BYTES = 255`, `CollisionCandidate`, `sanitize_torrent_name`, `sanitize_relative_path`, `sanitize_symlink_path`, `resolve_file_collisions`, `is_windows_reserved_name`, `truncate_component_preserving_ext`
  - `MERKLE_BLOCK_SIZE = 16_384`, `sha256`, `sha256_pair`, `merkle_zero_hash`, `merkle_root_from_nodes`, `merkle_root_from_piece_layer`, `merkle_root_from_file_bytes`, `compute_piece_layer`

---

## 2. Privacy & Network Compartment (`bt-net` / `bt-sys`)

- `bt-sys`: `InterfaceIndex(pub u32)`, `AdvisoryLockMode::{Shared, Exclusive}`, `AdvisoryFileLock`, `is_lock_contention_error`, `SocketFamily::{Ipv4, Ipv6}`, `OsInterfaceInfo`, `InterfaceEventKind`, `OsInterfaceEvent`, `InterfaceWatcher`, `list_network_interfaces`, `find_network_interface`, `if_nametoindex`, `verify_local_addr_on_interface`, `diff_interface_snapshots`, `bind_socket_to_interface`, `bind_socket_to_interface_source`, `verify_socket_bound_to_interface` (+ `netlink` `NlMsgHdr`, `IfInfoMsg`, `IfAddrMsg`, `RtAttrHdr`, `ParsedNetlinkMsg`, `parse_netlink_messages`, `parse_rtattrs`, `encode_route_dump_request`), OS process sandboxing (`SandboxRole`, `SandboxTier`, `SandboxPolicy`, `SandboxReport`, `apply_current_process_sandbox`, `spawn_confined_child`), native keystores (`dpapi`, Linux Secret Service over D-Bus, macOS Keychain), and WFP helper probing (`DEFAULT_WFP_HELPER_PIPE`, `probe_wfp_helper_status_json`).
- `bt-net` is the **only** workspace crate allowed to instantiate OS/Tokio sockets (`crates/bt-net/clippy.toml`; root `clippy.toml` bans `std::net::{TcpStream, TcpListener, UdpSocket, ToSocketAddrs}` and `tokio::net::{TcpStream, TcpListener, UdpSocket, lookup_host}` everywhere else).
- `bt-net` components:
  - Compartment & DNS: `NetworkCompartment`, `NetworkCompartmentConfig`, `CompartmentDnsResolver`, `InterfaceProvider`, `OsInterfaceProvider`, `MockInterfaceProvider`, `StrictTlsConfig`, `RustlsTransportStream`, `parse_tls_server_name`, `DohEndpoint`, `DotEndpoint`, `encode_dns_query`, `decode_dns_response`, `parse_doh_endpoint`, `parse_dot_endpoint`.
  - Hardened SOCKS5 & HTTP: `ProxyUdpSessionKey`, `Socks5RetryBackoff`, `Socks5UdpPacket`, `Socks5UdpRelay`, `PrefixedTransportStream`, `encode_socks5_addr`, `encode_socks5_udp_datagram`, `decode_socks5_udp_datagram`, `socks5_negotiate_auth`, `socks5_handshake_connect`, `socks5_handshake_udp_associate`, `http_connect_handshake`, `CompartmentHttpClient`, `HttpMethod`, `HttpRequest`, `HttpResponse`.
  - Privacy & `bt-sim`: `PrivacyPolicy`, `TrackerAnnouncePrivacy`, `Bep10PrivacyFields`, `effective_user_agent`, `effective_listen_port`, `build_tracker_announce_privacy`, `build_tracker_announce_privacy_with_iface`, `generate_peer_id`, `generate_peer_id_for_torrent`, `scrub_bep10_fields`, `apply_privacy_http_headers`, `resolve_non_compact_tracker_peer`, `SimNetHarness`, `SimNetTransport`, `SimDnsResolver`.
  - `I2pSam` is an unimplemented fail-closed placeholder in `0.3.x` that rejects all connections (`PolicyRejected`) rather than falling back to clearnet.

```rust
pub enum AddressFamilyPolicy { AutoFromInterface, Ipv4Only, Ipv6Only }
pub enum DnsPolicy {
    BoundDoH { endpoints: Vec<String> },
    BoundDoT { endpoints: Vec<String> },
    InterfaceDnsOnly,
    ProxyRemoteOnly,
}
pub enum ProxyKind { Socks5, HttpConnect }
pub struct ProxyAuth { pub username: String, pub password: String } // Debug-redacted
pub enum ProxyUdpMode { Disabled, Socks5UdpAssociate }

pub enum CompartmentPolicy {
    VpnInterface {
        if_name: String,
        address_family: AddressFamilyPolicy,
        strict_kill_switch: bool,
        suppress_v6_if_v4_only: bool,
        dns_policy: DnsPolicy,
    },
    Proxy {
        kind: ProxyKind,
        host: String,
        port: u16,
        auth: Option<ProxyAuth>,
        proxy_hostnames: bool,
        udp_mode: ProxyUdpMode,
        bind_interface: Option<String>,
    },
    I2pSam { sam_endpoint: SocketAddr },
    Clearnet { dns_policy: DnsPolicy },
}

pub enum TargetEndpoint {
    SocketAddr(SocketAddr),
    HostPort { host: String, port: u16 },
}

pub enum DnsError { LeakBlockedByPolicy(String), CompartmentClosed, Timeout, UpstreamError(String), NoRecords }
pub enum NetError {
    CompartmentClosed { reason: String },
    KillSwitchEngaged { interface: String },
    AddressFamilySuppressed { family: &'static str },
    Dns(DnsError),
    ProxyAuthFailed,
    ProxyUnreachable(String),
    PolicyRejected(String),
    TimedOut,
    ConnectionReset,
    BrokenPipe,
    WouldBlock,
    InvalidEndpoint(String),
    Io { kind: std::io::ErrorKind, message: String },
}

pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, family: AddressFamilyPolicy)
        -> BoxFuture<'a, Result<Vec<IpAddr>, DnsError>>;
}

pub trait NetTransport: Send + Sync {
    fn policy(&self) -> &CompartmentPolicy;
    fn is_compartment_ready(&self) -> bool;
    fn connect_tcp(&self, target: TargetEndpoint) -> BoxFuture<'_, Result<Box<dyn TransportStream>, NetError>>;
    fn listen_tcp(&self, bind_port: u16) -> BoxFuture<'_, Result<Box<dyn TransportListener>, NetError>>;
    fn bind_udp(&self, bind_port: u16) -> BoxFuture<'_, Result<Box<dyn TransportDatagram>, NetError>>;
    fn dns(&self) -> &dyn DnsResolver;
}
```

---

## 3. Transport & Wire Codecs (`bt-utp` / `bt-wire`)

### 3.1 Sans-I/O uTP Multiplexer (`bt-utp`)
- Wire & Wraparound Arithmetic: `UTP_VERSION = 1`, `UTP_HEADER_LEN = 20`, `MAX_EXTENSIONS = 16`, `MAX_SACK_BYTES = 252`, `PacketType::{Data, Fin, State, Reset, Syn}`, `UtpHeader`, `SelectiveAck`, `UtpPacket`, `encode_packet_into`, `SeqNr`, `seq_less`, `seq_less_eq`, `seq_diff`, `ts_from_u64`, `ts_diff_us`, `ts_diff_signed`, `ts_less`, `ts_min`.
- Congestion & PLPMTUD: `LEDBAT_TARGET_DELAY_US = 100_000`, `BASE_DELAY_WINDOW_US = 120_000_000`, `CongestionAlgorithm::{Ledbat, Cubic}`, `CongestionController`, `BaseDelayHistory`, `RttEstimator`, `Plpmtud`, `ip_udp_overhead`, `socks5_udp_headroom`.
- Mux, Timer & Async Adapter: `StandardUtpMux`, `UtpConfig`, `MuxStats`, `ConnParams`, `ConnState`, `ConnStats`, `HashedTimerWheel`, `BufferPool`, `canonical_addr`, `UtpSocketActor` (`spawn`, `spawn_recoverable`), `UtpActorHandle` (`is_socket_up`, `socket_lost`, `replace_socket`), `UdpSendErrorKind`, `classify_udp_send_error`.
```rust
pub struct UtpConnId(pub u32);
pub struct UtpMetrics {
    pub cwnd_bytes: u32,
    pub base_delay_us: u32,
    pub current_delay_us: u32,
    pub rtt_ms: u32,
    pub retransmits: u64,
    pub mtu_bytes: u16,
}
pub enum UtpError {
    InvalidHeader, TooManyExtensions, SequenceWrapViolation,
    BufferFull, ConnectionReset, TimedOut, InvalidState,
}
pub enum UtpPollEvent {
    IncomingAccepted(UtpConnId, SocketAddr),
    Connected(UtpConnId),
    Readable(UtpConnId),
    Writable(UtpConnId),
    Closed(UtpConnId),
    Error(UtpConnId, UtpError),
}
pub trait UtpMux: Send {
    fn connect(&mut self, remote: SocketAddr, now_us: u64) -> Result<UtpConnId, UtpError>;
    fn on_udp_packet(&mut self, from: SocketAddr, packet: &[u8], now_us: u64) -> Result<Vec<UtpPollEvent>, UtpError>;
    fn on_tick(&mut self, now_us: u64) -> Vec<UtpPollEvent>;
    fn poll_outbound(&mut self) -> Option<OutboundDatagram>;
    fn send(&mut self, id: UtpConnId, data: &[u8], now_us: u64) -> Result<usize, UtpError>;
    fn recv(&mut self, id: UtpConnId, out: &mut [u8]) -> Result<usize, UtpError>;
    fn close(&mut self, id: UtpConnId, now_us: u64) -> Result<(), UtpError>;
    fn metrics(&self, id: UtpConnId) -> Option<UtpMetrics>;
}
```

### 3.2 Peer Wire & MSE/PE Stream Obfuscation (`bt-wire`)
- Constants & Handshake: `HANDSHAKE_LEN = 68`, `DEFAULT_MAX_FRAME_SIZE = 4 * 1024 * 1024`, `DEFAULT_MAX_BLOCK_SIZE = 16 * 1024`, `MAX_ALLOWED_FAST_ITERATIONS = 100`, `DH_KEY_LEN = 96`, `MSE_MAX_PAD = 512`, `MSE_RC4_DROP = 1024`, `MSE_DH_PRIME`, `MSE_VC`, `MSE_CRYPTO_PLAINTEXT`, `MSE_CRYPTO_RC4`.
- Framing, Blocklist & BEP 6: `WireConfig`, `StandardWireCodec`, `WireRingBuffer`, `PeerHandshake::{new, with_dht, with_fast, with_extended, with_v2, supports_dht, supports_fast, supports_extended, supports_v2, to_bytes, encode, decode, matches_prefix_incremental, validate}`, `allowed_fast_set`, `allowed_fast_for_peer`, `mask_peer_ip_for_allowed_fast`, `normalize_ip`, `is_bogon_or_local_ip`, `is_valid_public_peer_addr`, `IpBlocklist`.
- Extensions (`BEP 9/10/11/21/54/55`): `ExtendedHandshake`, `Bep10Registry`, `UtMetadataMsg`, `MetadataAssembler`, `MetadataAssemblyStatus`, `PexFlags`, `PexPeer`, `UtPexMsg`, `PexConfig`, `PexRateLimiter`, `UploadOnlyMsg`, `DontHaveMsg`, `HolepunchMsg`, `HolepunchMsgType`.
- MSE/PE Stream Obfuscation & Session (`MsePolicy` / `EncryptionPolicy` alias): `Arcfour`, `DhKeyPair`, `validate_peer_public_key`, `MseStreamCipher`, `MseSessionMode`, `MseStepOutcome`, `MseInitiator`, `MseResponder`, `PeerBitfield`, `PeerWireSession`, `PeerWireSessionConfig`, `PeerWireEvent`. (MSE/PE provides legacy signature obfuscation only, never cryptographic confidentiality.)
```rust
pub enum MsePolicy { Disabled, Preferred, Required }
pub enum WireError {
    FrameTooLarge(u32), MalformedHandshake, ProtocolViolation(String),
    MsePolicyRejected, InvalidMessageLength, InvalidBitfield, IncompleteFrame,
}
pub trait PeerWireCodec: Send {
    fn max_frame_size(&self) -> u32;
    fn decode_next(&mut self, src: &[u8]) -> Result<(Option<PeerMessage>, usize), WireError>;
    fn encode(&mut self, msg: &PeerMessage, dst: &mut Vec<u8>) -> Result<(), WireError>;
}
```

---

## 4. Storage & State Persistence (`bt-disk` / `bt-state`)

### 4.1 Disk Engine (`bt-disk`)
- `BLOCK_SIZE = 16 * 1024`, `MAX_IOV = 64`.
- `FlushPriority::{Cheap, Normal, High, Critical}`, `VerifyResult::{V1Passed(u32), V1Failed(u32), V2Passed(u32), V2BlockFailed { piece, bad_blocks }}`.
- `DiskError`: `OutOfSpace`, `Io { kind, message }`, `PathConfinementViolation(String)`, `MissingFiles(String)`, `HashMismatch { piece }`, `CorruptBlock { piece, block }`, `CacheFull`, `TorrentNotRegistered(TorrentId)`, `InvalidOffset`, `MissingExpectedHash { piece }`, `HybridHashConflict { piece }`.
```rust
pub trait DiskEngine: Send + Sync {
    fn read_block(&self, block: BlockRef) -> BoxFuture<'_, Result<Arc<PooledBlock>, DiskError>>;
    fn write_block(&self, block: BlockRef, data: Arc<PooledBlock>) -> BoxFuture<'_, Result<(), DiskError>>;
    fn verify_piece(&self, torrent: TorrentId, piece: u32) -> BoxFuture<'_, Result<VerifyResult, DiskError>>;
    fn flush_piece(&self, torrent: TorrentId, piece: u32) -> BoxFuture<'_, Result<(), DiskError>>;
    fn check_missing_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<bool, DiskError>>;
    fn move_storage(&self, torrent: TorrentId, new_root: String) -> BoxFuture<'_, Result<(), DiskError>>;
    fn delete_files(&self, torrent: TorrentId) -> BoxFuture<'_, Result<(), DiskError>>;
    fn read_part(&self, torrent: TorrentId, piece: u32, offset: u32, len: u32) -> BoxFuture<'_, Result<Vec<u8>, DiskError>>;
    fn write_part<'a>(&'a self, torrent: TorrentId, piece: u32, offset: u32, data: &'a [u8]) -> BoxFuture<'a, Result<(), DiskError>>;
    fn stats(&self) -> DiskStats;
}
```
- Implementations & backends (`bt-disk`):
  - Engine & config: `BtDiskEngine` (`new`, `with_backend`, `register_torrent`, `unregister_torrent`, `allocate_mut_block`, `allocate_write_block`, `try_allocate_write_block`, `set_file_priority`, `set_file_priorities`, `ensure_empty_files`, `create_symlink`, `clear_piece`, `verify_range_checkpointed`, `flush_torrent`, `detailed_stats`, `trigger_flush`), `DiskConfig`, `DiskDetailedStats`, `VerifyCheckpoint`, `IoBackendKind`.
  - Layout & Merkle: `TorrentStorageLayout` (`try_new`, `new_v1`, `new_v2`, `new_hybrid`, `map_range`, `piece_geometry`, `set_file_priority`, wrapped in `Arc` copy-on-write snapshots), `FileLayoutEntry`, `PieceHashExpectation`, `TorrentHashMode`, `AllocationMode`, `OsCacheMode`, `compute_v2_piece_merkle_root`.
  - Pools & backends: `SlabPool`, `SlabStats`, `FdPool`, `FdPoolStats`, `StorageBackend`, `OsStorageBackend`, `SimStorageBackend`, `SlowDiskGate`.
  - `DiskEngine::check_missing_files` contract: returns `Ok(true)` when `save_path` is missing/unmounted or any wanted non-empty regular file (`!is_pad && priority > 0 && len > 0`) is absent, `Ok(false)` when present, and `Err(DiskError::PathConfinementViolation(_))` on symlink/reparse-point escapes.

### 4.2 State Store (`bt-state`)
- `CURRENT_SCHEMA_VERSION = 2` (includes `app_meta (meta_key TEXT PRIMARY KEY, value BLOB NOT NULL, updated_at_ms INTEGER NOT NULL DEFAULT 0)`), `DEFAULT_BATCH_INTERVAL_MS = 10_000`, `DEFAULT_BATCH_THRESHOLD = 64`, `DEFAULT_MAX_COMMIT_RETRIES = 3`.
- `SparseMerkleState::{Empty, PieceLayer, FullTree, CompactBlockLayer, VerifiedAll}` (`as_u8`, `from_u8`).
- `StateError`: `DbError(String)`, `CommitFailed(String)`, `CorruptResume(String)`, `VaultLocked`, `VaultCryptoError`, `MissingMount(String)`.
- `TorrentResumeRecord`: includes `piece_count: u32`, `merkle_blob: Vec<u8>`, `category: Option<String>`, `tags: Vec<String>`, `uploaded_delta: u64`, `downloaded_delta: u64`, `left: u64`, `file_remaps: BTreeMap<u32, String>`, `TorrentResumeRecord::new`, `has_verified_progress`.
- Implementations & Helpers: `SqliteStateStore` (3 bulk queries offloaded via `spawn_blocking` on startup), `StateStoreConfig`, `VaultMode`, `CommitStats`, `QuarantinedRecord`, `FlushLoopHandle`, `EphemeralStateStore`, `CompactBitfield`, `SparseMerkleBlob`, `VaultKey`, `SecretVault`, `vault::{encrypt_secret, decrypt_secret}`, `sanitize_resume_save_path`, `sanitize_resume_remap_path`, `verify_storage_mount`, `verify_torrent_mount_guard`, `RedactedSecret`, `redact_url`, `redact_sensitive`.
- Vault key protection: Windows (DPAPI), macOS (Keychain), and Linux (Secret Service over D-Bus) wrap the vault key natively; headless Linux or macOS setups without a desktop keyring daemon use a passphrase file (`--vault-passphrase-file` / `DISKRETE_VAULT_PASSPHRASE_FILE`) or systemd `LoadCredential=diskrete_vault_passphrase:...`.
```rust
pub trait StateStore: Send + Sync {
    fn is_ephemeral(&self) -> bool;
    fn save_torrent(&self, record: &TorrentResumeRecord) -> BoxFuture<'_, Result<(), StateError>>;
    fn load_all_torrents(&self) -> BoxFuture<'_, Result<Vec<TorrentResumeRecord>, StateError>>;
    fn remove_torrent(&self, id: TorrentId) -> BoxFuture<'_, Result<(), StateError>>;
    fn checkpoint_flush(&self) -> BoxFuture<'_, Result<(), StateError>>;
    fn store_secret<'a>(&'a self, key: &'a str, secret: &'a [u8]) -> BoxFuture<'a, Result<(), StateError>>;
    fn load_secret<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>>;
    fn save_meta<'a>(&'a self, _key: &'a str, _value: &'a [u8]) -> BoxFuture<'a, Result<(), StateError>> { ... }
    fn load_meta<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, StateError>> { ... }
    fn delete_meta<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), StateError>> { ... }
}
```

---

## 5. Discovery, Trackers & Swarm Core (`bt-tracker` / `bt-dht` / `bt-core`)

### 5.1 Trackers (`bt-tracker`)
- `TrackerEvent::{None, Started, Completed, Stopped}`.
- `TrackerError`: `UnsupportedScheme(String)`, `SsrfBlocked(String)`, `IdnaBlocked(String)`, `PrivatePolicyViolation`, `InvalidResponse(String)`, `TrackerFailureReason(String)`, `Transport(NetError)`, `TimedOut`.
- Client & URL/SSRF Policies: `CompartmentTrackerClient` (implements `TrackerBackend`), `TrackerClientConfig`, `AnnounceRuntimeContext`, `should_skip_tracker_url`, `TrackerUrlPolicy`, `SsrfPolicy`, `ParsedTrackerUrl`, `TrackerScheme`, `validate_tracker_url`, `validate_redirect_url`, `check_no_idna_punycode`, `check_no_prebaked_query_params`, `validate_ssrf_host_and_path`, `validate_ssrf_ip`, `derive_scrape_url`.
- Swarm Scheduler & Codecs: `TrackerSwarmState`, `TrackerSwarmConfig`, `ListenEndpoint`, `HashSlot`, `TrackerEntry`, `TrackerSlotKey`, `TrackerSlotState`, `ScheduledAnnounceJob`, `ParsedTrackerReply`, `ScrapeResponse`, `clamp_tracker_intervals` (`MIN_TRACKER_INTERVAL_SECS = 30`), `resolve_reply_non_compact_peers`, `MAX_TRACKER_BODY_BYTES`, `BEP15_*` / `BEP41_*` constants and UDP announce/connect/scrape codecs.
```rust
pub trait TrackerBackend: Send + Sync {
    fn should_skip(&self, url: &str, is_private: bool, policy: &CompartmentPolicy) -> bool;
    fn announce<'a>(&'a self, url: &'a str, req: AnnounceRequest) -> BoxFuture<'a, Result<AnnounceResponse, TrackerError>>;
}
```

### 5.2 Kademlia DHT (`bt-dht`)
- `DhtNodeId(pub [u8; 20])`.
- `DhtError`: `DisabledByPrivateFlag`, `DisabledByCompartment`, `RateLimited`, `InvalidPacket`, `InvalidBep42Id`, `SignatureInvalid`, `StorageFull`.
- `DhtAction`: `SendPacket { to, payload }`, `DiscoveredPeers { info_hash, peers }`, `SampledInfoHashes(Vec<InfoHashV1>)`.
- Engine & Extensions: `StandardDhtEngine` (implements `DhtEngine`), `DhtConfig`, `DhtStats`, `AnnouncePeerParams`, `Bep44PutParams`, `KrpcMessage`, `KrpcBody`, `KrpcQuery`, `KrpcResponse`, `KrpcErrorMsg`, `KrpcWant`, `decode_krpc_packet`, `encode_krpc_query`, `encode_krpc_response`, `encode_krpc_error`, `crc32c`, `compute_bep42_crc`, `generate_bep42_node_id`, `verify_bep42_node_id`, `ExternalIpVoter`, `Bep44Store`, `StoredBep44Item`, `bep44_immutable_target`, `bep44_mutable_target`, `sign_bep44_mutable`, `verify_bep44_mutable`, `RoutingTable`, `RoutingContact`, `KBUCKET_SIZE = 8`, `GlobalUploadLimiter`, `PerIpDosBlocker`.
```rust
pub trait DhtEngine: Send {
    fn node_id(&self) -> DhtNodeId;
    fn set_stealth_mode(&mut self, enabled: bool);
    fn on_packet(&mut self, from: SocketAddr, payload: &[u8], now_ms: u64) -> Result<Vec<DhtAction>, DhtError>;
    fn on_tick(&mut self, now_ms: u64) -> Vec<DhtAction>;
    fn get_peers(&mut self, info_hash: InfoHashV1, is_private: bool, now_ms: u64) -> Result<Vec<DhtAction>, DhtError>;
}
```

### 5.3 Sharded Swarm Core (`bt-core`)
- **Supervisor & Multi-Index (`supervisor.rs`, `index.rs`, `shard.rs`)**:
  - `SessionOptions::new`, `SessionSupervisor::start` / `start_with_defaults`, `MetadataCallback`, `OutboundTransportPreference`.
  - `SessionHandle` async/non-blocking control plane: `add_torrent`, `add_torrent_with_resume`, `add_magnet`, `add_magnet_now`, `remove_torrent`, `remove_torrent_now`, `pause_torrent`, `resume_torrent`, `set_selected_files`, `release_quarantined_torrent`, `add_peers`, `set_piece_deadline`, `seek_stream_window`, `fetch_webseed_piece`, `shutdown`, `subscribe_events`, `torrent_status`, `list_snapshots`, `evaluate_queue_and_share_limits`, `check_picker_invariant`, `connection_counts`, `tcp_listen_addr`, `utp_listen_addr`, `socket_status`, `is_compartment_ready`, `dht_stats`, `recorded_dht_queries`, `recorded_lsd_packets`, `block_ip`, `block_cidr`, `set_metadata_callback`, `map_clearnet_ports`, `announce_lsd`, `is_vpn_nat_pmp_enabled`, `state`.
  - Kill-switch recovery: the TCP listener, uTP socket and DHT socket are dropped when the compartment tears them down and re-opened through `NetTransport` (same TCP/uTP port) once `is_compartment_ready()` holds again; a torn-down socket is never reused and uTP connections do not carry over. `SessionHandle::socket_status` (`SessionSocketStatus` / `SessionSocketState`) reports each socket, `tcp_listen_addr` / `utp_listen_addr` are `None` while down, and `SessionHandle::is_compartment_ready` stays `false` until every torn-down socket is bound again.
  - `SwarmDisk::set_torrent_file_priorities` propagates file selections to the disk engine before resuming; `TorrentExtrasRecord` persists `raw_info_bytes` (via `torrent_info:{id}`), `magnet_uri`, `final_save_path`, `quarantine_reason`, `awaiting_file_selection`, `pause_on_metadata`, and `file_priorities` under `torrent_extras:{id}`.
  - `TorrentIndex` (`TorrentIndexEntry`, `shard_for_torrent`): $O(1)$ lookup by `TorrentId`, `InfoHashV1`, `InfoHashV2`, truncated v2, and MSE `req2` (`mse_req2_hash`), with `inbound_accept_enabled` (`insert_with_inbound`, `set_inbound_accept_enabled`) gating paused torrents out of inbound MSE/handshake lookups.
  - FIFO per-`TorrentId` disk teardown serialization ensures re-entrant remove+re-add inside metadata callbacks drains prior teardown before registering new layouts; uploads and BEP 52 Merkle isolation route through `DiskEngine::read_block`.
- **Picker, Smart Ban, Choking, Queueing, Web Seeds, Holepunch, Security & NAT/LSD**:
  - `PieceSlot` (`size_of::<PieceSlot>() <= 8`), `PiecePicker` (`check_invariant()`, seed memory shedding, streaming deadline & seek cancellation), `SmartBan` (`SmallVec` per-block attribution, Parole, 1-strike v2 Merkle block ban).
  - `ChokeEngine`, `SuperSeedState`, `QueueManager`, `ShareLimitPolicy`, `WebSeedClient` (`NetTransport` + SSRF/IDNA/redirect + `.pad` skip), `HolepunchManager` (Clearnet-only + `!is_private` + non-bogon), `NatMapper` (`with_reply_timeout`, `map_vpn_tunnel_tcp_and_udp`, `unmap_vpn_tunnel_ports`, 3s bounded reply wait, reply port/lifetime validation, `ShardCmd::UpdateExternalPort` propagation to `TrackerSwarmState`) / `LsdService` (Clearnet-only + `!is_private`).
  - Scanner & MOTW: exclusive per-scan staging directories (`0700` on Unix) and incremental per-file Windows MOTW (`Zone.Identifier`) / macOS `com.apple.quarantine` on piece completion and cross-volume staging promotion.

---

## 6. Daemon IPC, HTTP/WS API & RBAC (`bt-api` / `bt-app`)

- Core integration: `SwarmEvent` (`TorrentAdded`, `MetadataReceived`, `PrivateLockdownActivated`, `PiecePassed`, `PieceFailed`, `V2BlocksIsolated`, `PeerBanned`, `TorrentCompleted`, `TorrentRemoved`) + `SessionHandle::{list_snapshots, torrent_status}` back `DeltaSyncFrame` generation; `SessionHandle::{set_piece_deadline, seek_stream_window, evaluate_queue_and_share_limits, read_torrent_slice, torrent_stream_info, recheck_torrent, set_sequential, has_piece}` back HTTP `Range` streaming and queue/share-limit enforcement.
- **Core Control-Plane Types (`bt-api`)**:
  - `RbacScope::{ReadOnly, StandardRemote, StreamOnly, DesktopUi, Admin}` (`DesktopUi` denies hooks, secrets, token management, `ShutdownDaemon`, and `Admin`/`DesktopUi` QR minting with `403`, and confines `save_path` to `approved_save_roots`)
  - `DeltaSyncFrame { rid: u64, full_update: bool, removed: Vec<TorrentId> }` (`removed` serialized as `Vec<u64>`)
  - `ApiError::{Unauthorized, ForbiddenScope { required }, RateLimited, HostOrOriginRejected, RangeNotSatisfiable, Core(CoreError)}` (wrapped by `ControlError` / `ErrorEnvelope { code, error, required_scope }`)
- **Default Local IPC (`bt-sys::ipc`)**: `LocalIpcEndpoint::from_data_dir` (`0700` dir + `0600` Unix socket + `SO_PEERCRED`/`getpeereid` same-UID check on Unix; owner-only SID DACL + `PIPE_REJECT_REMOTE_CLIENTS` Named Pipe on Windows) — zero open localhost TCP ports; `SecurityConfig::require_local_ipc_auth` enforces bearer auth on Local IPC (`401` when unauthenticated), using `0600` `desktop-ui.token` (`DesktopUi`) for the supervised desktop shell and an in-memory `Admin` token for supervision.
- **Opt-In LAN HTTPS & Security (`bt-api`, `bt-net`)**:
  - `LanTlsIdentity`: ECDSA P-256 self-signed X.509 cert (`SAN = explicit LAN IP [+ *.local]`, SHA-256 SPKI pin, persisted in the encrypted vault), `rustls` + `ring` crypto provider, bound via `bt_net::listen_explicit_lan_tcp` (rejects `0.0.0.0`, `::`, multicast, and active VPN exit IPs; zero UPnP).
  - `AuthStore` / `SecurityConfig`: off-thread Argon2id (`tokio::task::spawn_blocking`, 4-permit semaphore), capped LRU per-IP/global decaying `IpRateLimiter` (`429`), `/64` IPv6 rate-limit bucketing, 120s single-use `QrPairingTicket` (`https://<lan-ip>:<port>/pair?fp=<64hex>#<code>`), `HttpOnly; SameSite=Strict; Secure; Max-Age` session cookie (`bt_session`) + Bearer token, `POST /api/v1/auth/logout`, `Host` allowlist (DNS-rebinding block), `Origin` + `Sec-Fetch-Site` + form-CT CSRF guard, `BASE_URL` stripping, and explicit `TrustedProxyHeader::{None, XForwardedFor, XRealIp, Forwarded}` with `CidrPrefix` `trusted_proxy_cidrs`.
  - Bounded listeners & timeouts: LAN HTTPS accept loop acquires global (`128`) and per-IP (`16`) semaphore permits before `5s` TLS handshake timeout; HTTP reads enforce `5s` header, `15s` body, `30s` idle timeouts, `16 KiB` unauthenticated body ceiling (`MAX_UNAUTH_BODY_BYTES`), and `50ms` accept-error backoff.
- **REST API v1 & Pagination (`http.rs`, `sync.rs`)**:
  - Local safety: `POST /api/v1/torrents/{id}/inspect/{file_idx}` uses `bt_disk::path::open_confined_file` and hashes the pinned regular-file handle, returning `FileInspectReport { rel_path, exists, bytes_on_disk, sha256_hex, magic_kind, magic_mismatch_warning }` under `ReadFilesOrStreamInfo` RBAC. `POST /api/v1/torrents/{id}/scan/{file_idx}` requires `Admin` and returns `LocalScanReport { rel_path, engine, bucket, threat_name, summary }`; `bucket` is `clean`, `pua_or_crack`, `malware`, `unavailable`, or `error`. At most two inspect jobs and one scan job run per API runtime; excess requests return `429`. Scanner preflight rejects non-confined files, though external OS scanner CLIs reopen paths independently.
  - Public/Auth: `GET /api/v1/health`, `POST /pair`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/pair-qr` (`Admin`), `GET|POST /api/v1/auth/tokens` (`Admin`), `DELETE /api/v1/auth/tokens/{token_id}` (`Admin`).
  - Read & Manage: `GET /api/v1/status` (`StatusResponse` with `privacy_health: PrivacyHealthView`, omitting `bound_interface` / `mapped_external_port` for `ReadOnly`, exposing live `compartment_policy`, `compartment_ready`, `restart_required`, `respawn_required`, `sandbox_tiers: Option<SandboxDiagnosticsView>`, `ipv6_leak_risk_unknown`, and `vpn_nat_pmp_enabled`), `GET /api/v1/torrents?filter=&search=&sort=&desc=&offset=&limit=` (`PaginatedTorrentsResponse` with `TorrentFilter::{all,active,downloading,seeding,paused,completed}`, `TorrentSortField::{id,name,size,progress,left_bytes,downloaded,uploaded,peers}`, `limit` clamped `1..=500`, `TorrentView`), `POST /api/v1/torrents` (`StandardRemote` restricted to `approved_save_roots`; `Admin` for arbitrary paths; atomic `initial_paused`), `GET /api/v1/torrents/{id}`, `GET /api/v1/torrents/{id}/files`, `POST /api/v1/torrents/{id}/files/select` (`StandardRemote | Admin`, rejects out-of-range indices with `400`; plain `resume` rejected while `awaiting_file_selection`), `POST /api/v1/torrents/{id}/quarantine/release` (`Admin`-only, retryable on failed staging move), `POST /api/v1/torrents/{id}/{pause,resume,recheck,options}`, `DELETE /api/v1/torrents/{id}?delete_files=` (`Admin` when `delete_files=true` unless explicitly permitted).
  - Admin fail-closed (`403 ForbiddenScope { required: Admin }` for non-`Admin`): `GET|PUT /api/v1/admin/network` (persists `network_settings` to `app_meta` and reports `applied: false, restart_required: true, live_compartment`), `PUT /api/v1/admin/hooks`, `GET /api/v1/admin/secrets`, `POST /api/v1/admin/shutdown`.
- **WebSocket Monotonic `rid` Delta Sync (`GET /api/v1/ws?since_rid=N`, RFC 6455)**:
  - `SharedSnapshotStore` pushes chunked `DeltaSyncPacket` frames (`MAX_WS_SYNC_CHUNK_BYTES = 2 MiB` keeping 10k snapshots under the `4 MiB` WS frame limit); falls back to `full_update = true` when subscriber `since_rid` falls behind `DEFAULT_MAX_RETAINED_REVISIONS = 512`.
- **Permit-Free RFC 9110 Range Streaming (`range.rs`)**:
  - `GET /api/v1/torrents/{id}/stream` and `GET /api/v1/torrents/{id}/stream/{file_idx}` (`StreamOnly | StandardRemote | Admin`; blocks non-Admin access on quarantined torrents), `bytes=start-end` / `bytes=start-` / `bytes=-suffix`, EOF clamp, `200`/`206`/`416`, token-scoped `X-Stream-Id` instant seek cancellation via `StreamCoordinator` -> `SessionHandle::seek_stream_window`, permit-free `DiskEngine::read_block`.
- **Daemon & CLI (`bt-app`: `diskreted`, `diskrete-ctl`)**: `DaemonInstance` with `AdvisoryFileLock` single-instance enforcement, restart restoration of persisted `network_settings` and `torrent_extras:{id}` from `app_meta`, `MAX_GRACEFUL_SHUTDOWN_MS = 3_000` staged shutdown (`<=2s` stopped announces, `<=500ms` uTP `ST_FIN`, WAL flush, `<=1s` Clearnet NAT unmap), and `diskrete-ctl` (`status|list|add|pause|resume|recheck|remove|pair-qr|stream-url|check-release|shutdown`).

---

## 7. Shared UI SPA, Phone Remote PWA & Desktop IPC Bridge (`ui/`)

- **Control Transport (`ui/src/transport/ControlTransport.ts`)**:
  - `HttpControlTransport` consumes REST (`/api/v1/*`, `/pair`) and RFC 6455 WebSocket (`/api/v1/ws?since_rid=N`) with `BASE_URL` subpath prefix normalization.
  - `DesktopBridgeControlTransport` activates automatically when `window.__BT_DESKTOP_BRIDGE__` (`BtDesktopBridge`) is injected by the Tauri v2 desktop shell:
    - Required: `request<T>({ method, path, query, body }) -> Promise<{ status, data, error? }>` over `0600` UDS / Owner-DACL Named Pipe IPC; `subscribeDeltaSync(sinceRid, onPacket, onStateChange) -> () => void`.
    - Optional: `getEnvironment()`, `resolveStreamUrl(torrentId, fileIndex, rawStreamUrl)`, `pickDirectory()`, `revealPath(path)`, `runLeakSelfTest(settings)`.
- **Security & UX Guarantees**:
  - `DeltaSyncState` applies monotonic `rid` diffs atomically across chunk series (`deltaResume.ts`), preserving object references (`===`) and DOM nodes in the fixed-height virtual table (`MAX_RENDERED_ROWS = 40`).
  - `inspectFilenameSafety` and `sanitizeStreamUrl` reject unsafe stream schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `//`), flag executable/disk-image/macro/double extensions, and escape Unicode BiDi/zero-width controls (`U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+061C`) as `[U+XXXX:...]`.
  - `parsePairingUrl` + `scrubPairingFragmentFromHistory` enforce `https:`, 64-hex `?fp=`, `#<code>` fragment removal before exchange; pure local SVG QR code rendering (`qrcode-generator`, MIT).
  - PWA shell (`ui/public/manifest.webmanifest` `share_target`, `ui/public/sw.js`) uses network-first navigations, caches static shell assets only, and strictly bypasses `/api/`, `/pair`, `/stream`, `Authorization`, `?fp=`, `?code=`, and `#` fragments.
  - `runKillSwitchLeakSelfTest` derives posture strictly from live daemon status (never fabricating synthetic pass results).

---

## 8. Tauri v2 Desktop Shell & Built-In Declarative Automation (`src-tauri/` / `bt-core::automation` / `bt-app`)

- **Disk Space Verification (`bt-sys::fs` + `bt-core::automation`)**:
  - `bt_sys::fs::{available_disk_space, check_disk_space_sufficient}` (`statvfs` on Unix, `GetDiskFreeSpaceExW` on Windows with existing-ancestor resolution; overflow-safe saturating reserve checks verified under `miri`).
  - `DiskSpaceProbe` trait (`OsDiskSpaceProbe`, `SimDiskSpaceProbe`), `DiskSpacePolicy`, and `verify_pre_start_disk_space` enforce `507 insufficient_disk_space` (`ControlError::Automation`) fail-closed checks on unpaused add, file selection, and resume.
- **Built-In Declarative Automation (`bt-core::automation` + `bt-api`)**:
  - **Categories, Tags & Auto-TMM**: `AutomationManager`, `CategoryConfig`, `TorrentAutomationMeta`, `TorrentMetadataUpdate`, `RelocationRecord`, backed by `SessionHandle::move_storage` and `SessionHandle::lookup_by_info_hashes`.
  - **Atomic Watch Folders**: `WatchFolderRule`, `WatchFolderScanner`, `WatchScanReport` strictly parse + add `.torrent`/`.magnet` into `SessionHandle` via no-follow single-open BEFORE deleting or renaming source files.
  - **XXE-Safe RSS Auto-Downloader**: `RssAutoDownloader`, `parse_rss_or_atom` (bounded size, rejects `<!DOCTYPE`/`<!ENTITY`), `WebSeedClient::fetch_url_bytes` (strict `bt_net::NetTransport` compartment routing), bounded linear-time `regex::RegexBuilder`, `RssEpisodeFilter`, `seen_guids` dedup, capped per-poll fetches (`16`), and repeated-failure GUID retirement (`3`).
  - **Weekly Scheduler**: Fixed zero-heap `[u64; 158]` `bitset<10080>` (`AltSpeedScheduler`, `BandwidthLimits`).
  - **Argv-Only No-Shell Hooks**: `ExternalHookRunner` (`ExternalHookConfig`, `HookEvent`, `HookMetadata`, `HookExecutionResult`) spawns `Command::new(&program).args(&resolved_argv)` directly with cleared environment, per-argument single-pass placeholder substitution, leading-`-` and NUL rejection, `timeout_ms` enforcement, Windows Job Object (`KILL_ON_JOB_CLOSE`) / Unix process-group cleanup (`bt_sys::process`), and default refusal of shell/script wrappers (`allow_script_wrappers = false`).
  - **API Endpoints (`bt-api`)**: `GET|PUT /api/v1/admin/network`, `PUT /api/v1/admin/hooks`, `GET|PUT /api/v1/automation/{categories,watch-folders,rss,schedule,hooks}`, `POST /api/v1/automation/watch-folders/scan`, `GET|POST /api/v1/torrents/{id}/metadata`, plus `ControlClient::{for_lan_https_target, set_torrent_metadata}` and `ApiAction::ManageAutomation`.
- **Tauri v2 Desktop Shell (`bt-app::desktop` + `src-tauri/`)**:
  - `DesktopShellMode::{SupervisedLocalIpc, EmbeddedLocalIpc, RemoteThinClientTls}` (`SupervisedLocalIpc` default spawns `diskreted --role supervisor` supervising confined `Engine`, `ParserWorker`, and `ExecLauncher` workers with zero in-process torrent/tracker sockets in the WebView host), `DesktopShellConfig`, `DEFAULT_DESKTOP_CSP` (strict `connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost`, `frame-ancestors 'none'`), `validate_strict_csp`, `DesktopBridgeHandler`, `DeepLinkIntake` (post-decode control-byte, UNC/device, and `O_NOFOLLOW | O_NONBLOCK` regular-file checks, added `paused: true`), `preload_bridge_script`, `audit_tauri_config_json`, `audit_tauri_capabilities_json` implement `window.__BT_DESKTOP_BRIDGE__` over owner-only Local IPC (`0600` UDS / Named Pipe, zero TCP ports) or SPKI-pinned TLS, pinning `tauri >= 2.11.6` with `withGlobalTauri: false`.

---

## 9. Scale, Fuzzing & Release Verification (`bt-app` / `fuzz/` / `.github/`)

- **10,000-Torrent Scale & Memory Shedding (`bt-core`, `bt-disk`, `bt-api`)**:
  - `PiecePicker::{new_seed, all_have_bitfield, apply_have_bitfield}` (`0 B` picker heap in seed mode; $O(P)$ bulk bitfield application); `SessionHandle::change_seq()` skips unchanged snapshot refreshes across 16 shards; `SharedSnapshotStore` caches `ServerStatsView`, uses allocation-free case-insensitive matching, $O(\text{offset}+\text{limit})$ `(All, None, Id)` traversal, and `select_nth_unstable_by` partial sorting.
  - Benchmark entrypoints: `bt-core/examples/scale_10k_bench.rs`, `bt-api/examples/api_scale_10k_bench.rs`, and `bt-core/tests/scale_10k.rs`.
- **Fuzz Targets**: 17 `cargo-fuzz` targets (`fuzz_api`, `fuzz_bencode`, `fuzz_dht`, `fuzz_disk_parts`, `fuzz_layout`, `fuzz_magnet`, `fuzz_metainfo`, `fuzz_misc_parsers`, `fuzz_mse`, `fuzz_nat_lsd`, `fuzz_net_parsers`, `fuzz_peer_driver`, `fuzz_rss`, `fuzz_scanner`, `fuzz_tracker`, `fuzz_utp`, `fuzz_wire`) + `tests/fuzz/run_24h_campaign.sh`.
- **Opt-In Release Verification (`crates/bt-app/src/release_check.rs`, `diskrete-ctl check-release`)**:
  - Clean startup performs **zero** automatic update checks or outbound network requests (`zero_phone_home` invariant preserved).
  - Manual `diskrete-ctl check-release` routes all manifest and artifact fetches strictly through `bt_net::NetTransport`, requires `https:` URLs and an explicit compartment flag for `--manifest-url`, falls back to `PINNED_RELEASE_ROOT_PUBKEY_HEX` (`PinnedRootKeyUnconfigured` fail-closed when unset), applies SSRF and IDNA guards, bounds response reads, verifies Ed25519 manifest signatures (`ed25519-dalek = "3"`), enforces SemVer anti-downgrade (`SemVer`), monotonic `seq` (`min_seq`) and `expires_at` freshness, and verifies SHA-256 digests (`verify_signed_manifest_bytes`, `verify_artifact_bytes`, `verify_artifact_file`).
- **Reproducible Packaging & CI/Release Workflows**:
  - `.github/workflows/ci.yml` gates `[ubuntu-latest, windows-latest]`, `ui` + `src-tauri`, `fuzz-smoke`, `miri`, `cargo-deny`, and Linux `ip netns` zero-leak tests.
  - `.github/workflows/release.yml` produces tagged reproducible builds (`SOURCE_DATE_EPOCH`) across Windows (Inno Setup 6 `.exe`), Linux (AppImage/`.deb`/`.rpm` + headless `.tar.gz` bundling `packaging/systemd/diskreted.service`), and static musl `gcr.io/distroless/static-debian12:nonroot` verification (`packaging/docker/Dockerfile.diskreted`, `diskrete-ctl status` Local IPC healthcheck, zero TCP listeners), plus post-package smoke checks, verified `SHA256SUMS`, SPDX 2.3 SBOMs (`sbom-rust.spdx.json`, `sbom-ui.spdx.json` via `packaging/scripts/generate_sbom_and_checksums.mjs`), release notes (`packaging/scripts/generate_release_notes.mjs`), and Ed25519 manifest signing (macOS `.dmg` builds are temporarily paused).
  - `packaging/systemd/diskreted.service` runs `diskreted` as unprivileged `User=diskrete` with `ProtectSystem=strict`, empty capability bounding set, `UMask=0077`, `StateDirectory=diskrete`, `LoadCredential=diskrete_vault_passphrase:/etc/diskrete/vault-passphrase`, and documented `DISKRETED_COMPARTMENT_ARGS` kill-switch flags; desktop bundle uses `diskrete-desktop` / `org.diskrete.desktop`.
- **Private-Tracker & Swarm Identity (`docs/PRIVATE_TRACKER_CONFORMANCE_REPORT.md`, `private_tracker_report`)**:
  - Unified workspace identity: `-DK0400-` (`PEER_ID`), `Diskrete/0.4.0` (`User-Agent`), `"Diskrete 0.4.0"` (BEP 10 `v`), and `DK04` (DHT `v`), with per-`(compartment, torrent)` CSPRNG `peer_id`s, HMAC-SHA256 tracker `key`s, opt-in Stealth Mode on public swarms, and strict BEP 27 `private=1` lockdown.
