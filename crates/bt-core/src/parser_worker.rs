//! Capability-less out-of-process parser worker (`bt-core::parser_worker`).
//!
//! Runs untrusted bencode/`.torrent`, BEP 9 `info` dict, XML RSS/Atom, and
//! archive header parsing inside a maximally confined child process (no network,
//! no child exec, memory/dump hygiene, strict allowlisted syscalls on Linux)
//! communicating over bounded length-prefixed stdin/stdout pipes.

use std::collections::BTreeMap;
#[cfg(windows)]
use std::ffi::OsStr;
use std::io::{self, Write as _};
use std::path::PathBuf;
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bt_bencode::BencodeError;
use bt_metainfo::{
    FileEntry, InfoHashSet, InfoHashV1, InfoHashV2, MetainfoError, TorrentMetainfo, TorrentVersion,
};
#[cfg(not(windows))]
use bt_sys::sandbox::{ConfinedChild, spawn_confined_child};
use bt_sys::sandbox::{
    SandboxPolicy, SandboxReport, SandboxRole, SandboxTier, apply_current_process_sandbox,
};
#[cfg(windows)]
use bt_sys::sandbox_windows::{WindowsRestrictedChild, spawn_windows_restricted_worker};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use crate::automation::{
    AutomationError, DEFAULT_MAX_TORRENT_FILE_BYTES, RssFeedItem, parse_rss_or_atom,
};
use crate::worker_proto::{
    ArchiveInspectError, ArchiveInspectLimits, ArchiveListing, WireSandboxReport,
    inspect_archive_headers, read_envelope, write_envelope,
};

/// Default per-request wall-clock timeout enforced on the out-of-process parser worker (`10 s`).
pub const DEFAULT_PARSER_WORKER_TIMEOUT: Duration = Duration::from_secs(10);

/// High-level request variants handled by a parser worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParserRequest {
    ParseTorrent {
        raw_bytes: Vec<u8>,
    },
    ParseBep9Metadata {
        info_bytes: Vec<u8>,
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    },
    ParseRssOrAtom {
        xml_bytes: Vec<u8>,
        max_feed_bytes: usize,
    },
    InspectArchiveHeaders {
        archive_bytes: Vec<u8>,
        filename_hint: String,
        limits: ArchiveInspectLimits,
    },
}

/// High-level response variants emitted by a parser worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParserResponse {
    Torrent(Box<TorrentMetainfo>),
    RssItems(Vec<RssFeedItem>),
    Archive(ArchiveListing),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum WorkerBootstrapHeader {
    Hello { report: WireSandboxReport },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum WireRequestHeader {
    ParseTorrent,
    ParseBep9Metadata {
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    },
    ParseRssOrAtom {
        max_feed_bytes: usize,
    },
    InspectArchiveHeaders {
        filename_hint: String,
        limits: ArchiveInspectLimits,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireFileEntry {
    path: Vec<String>,
    length: u64,
    offset: u64,
    is_pad: bool,
    is_executable: bool,
    is_hidden: bool,
    symlink_target: Option<Vec<String>>,
    pieces_root: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct WireTorrentMetainfo {
    version: String,
    info_hash_v1: Option<[u8; 20]>,
    info_hash_v2: Option<[u8; 32]>,
    name: String,
    is_single_file: bool,
    piece_length: u32,
    total_size: u64,
    is_private: bool,
    files: Vec<WireFileEntry>,
    v1_piece_hash_count: usize,
    piece_layer_counts: Vec<([u8; 32], usize)>,
    tracker_tiers: Vec<Vec<String>>,
    web_seeds: Vec<String>,
    http_seeds: Vec<String>,
    comment: Option<String>,
    created_by: Option<String>,
    creation_date: Option<i64>,
    info_offset: Option<usize>,
    info_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum WireResponseHeader {
    Torrent(Box<WireTorrentMetainfo>),
    RssItems(Vec<RssFeedItem>),
    Archive(ArchiveListing),
    MetainfoErr {
        code: String,
        limit: Option<usize>,
        offset: Option<usize>,
        message: String,
    },
    AutomationErr {
        code: String,
        size: Option<usize>,
        limit: Option<usize>,
        message: String,
    },
    ArchiveErr(ArchiveInspectError),
}

/// Abstract parser backend so callers default to [`InProcessParser`] in isolated unit tests
/// while production daemon engines offload untrusted parsing to [`OutOfProcessParserWorker`].
pub trait ParserBackend: Send + Sync {
    /// Parses a complete `.torrent` payload (`<= 32 MiB`).
    fn parse_torrent(&self, raw_bytes: &[u8]) -> Result<TorrentMetainfo, MetainfoError>;

    /// Parses raw BEP 9 `ut_metadata` `info` dictionary bytes and verifies expected info-hashes.
    fn parse_bep9_metadata(
        &self,
        info_bytes: &[u8],
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    ) -> Result<TorrentMetainfo, MetainfoError>;

    /// Parses an untrusted RSS 2.0 / Atom XML feed strictly.
    fn parse_rss_or_atom(
        &self,
        xml_bytes: &[u8],
        max_feed_bytes: usize,
    ) -> Result<Vec<RssFeedItem>, AutomationError>;

    /// Inspects archive headers strictly in memory without decompressing payloads.
    fn inspect_archive_headers(
        &self,
        archive_bytes: &[u8],
        filename_hint: &str,
        limits: &ArchiveInspectLimits,
    ) -> Result<ArchiveListing, ArchiveInspectError>;

    /// Returns the last observed OS sandbox report if running out-of-process.
    fn last_sandbox_report(&self) -> Option<SandboxReport> {
        None
    }
}

/// Default in-process parser backend used by unit and deterministic simulation tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct InProcessParser;

impl ParserBackend for InProcessParser {
    fn parse_torrent(&self, raw_bytes: &[u8]) -> Result<TorrentMetainfo, MetainfoError> {
        if raw_bytes.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
            return Err(MetainfoError::Bencode(BencodeError::InputTooLarge {
                limit: DEFAULT_MAX_TORRENT_FILE_BYTES,
            }));
        }
        bt_metainfo::parse_torrent(raw_bytes)
    }

    fn parse_bep9_metadata(
        &self,
        info_bytes: &[u8],
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    ) -> Result<TorrentMetainfo, MetainfoError> {
        verify_raw_info_hashes(info_bytes, expected_v1, expected_v2)?;
        let parsed = bt_metainfo::parse_info_bytes(info_bytes)?;
        verify_parsed_info_hashes(&parsed.info_hashes, expected_v1, expected_v2)?;
        Ok(parsed)
    }

    fn parse_rss_or_atom(
        &self,
        xml_bytes: &[u8],
        max_feed_bytes: usize,
    ) -> Result<Vec<RssFeedItem>, AutomationError> {
        parse_rss_or_atom(xml_bytes, max_feed_bytes)
    }

    fn inspect_archive_headers(
        &self,
        archive_bytes: &[u8],
        filename_hint: &str,
        limits: &ArchiveInspectLimits,
    ) -> Result<ArchiveListing, ArchiveInspectError> {
        inspect_archive_headers(archive_bytes, filename_hint, limits)
    }
}

type WorkerReply = io::Result<Option<(WireResponseHeader, Vec<u8>)>>;

struct ParserWriteJob {
    header: WireRequestHeader,
    blob: Vec<u8>,
}

struct PersistentParserChild {
    #[cfg(windows)]
    confined: WindowsRestrictedChild,
    #[cfg(not(windows))]
    confined: ConfinedChild,
    write_tx: Option<mpsc::SyncSender<ParserWriteJob>>,
    write_done_rx: mpsc::Receiver<io::Result<()>>,
    writer_join: Option<std::thread::JoinHandle<()>>,
    rx: mpsc::Receiver<WorkerReply>,
    reader_join: Option<std::thread::JoinHandle<()>>,
    report: SandboxReport,
    force_kill: bool,
}

impl Drop for PersistentParserChild {
    fn drop(&mut self) {
        // Dropping `write_tx` signals the writer thread to exit and close `stdin`.
        drop(self.write_tx.take());
        if self.force_kill {
            let _ = self.confined.terminate(1);
            let _ = self.confined.wait();
            let writer = self.writer_join.take();
            let reader = self.reader_join.take();
            if (writer.is_some() || reader.is_some())
                && let Err(err) = std::thread::Builder::new()
                    .name("diskrete-parser-reap".to_owned())
                    .spawn(move || {
                        if let Some(join) = writer {
                            let _ = join.join();
                        }
                        if let Some(join) = reader {
                            let _ = join.join();
                        }
                    })
            {
                let _ = err;
            }
            return;
        }
        if let Some(join) = self.writer_join.take() {
            let _ = join.join();
        }
        let started = Instant::now();
        let wait_limit = Duration::from_millis(150);
        loop {
            match self.confined.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < wait_limit => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.confined.terminate(1);
                    let _ = self.confined.wait();
                    break;
                }
            }
        }
        if let Some(join) = self.reader_join.take() {
            let _ = join.join();
        }
    }
}

/// Out-of-process capability-less parser worker communicating over length-framed stdio pipes.
pub struct OutOfProcessParserWorker {
    worker_exe: PathBuf,
    request_timeout: Duration,
    last_report: RwLock<Option<SandboxReport>>,
    session: Mutex<Option<PersistentParserChild>>,
}

impl std::fmt::Debug for OutOfProcessParserWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutOfProcessParserWorker")
            .field("worker_exe", &self.worker_exe)
            .field("request_timeout", &self.request_timeout)
            .field("last_report", &self.last_report.read().clone())
            .finish_non_exhaustive()
    }
}

impl OutOfProcessParserWorker {
    /// Creates an out-of-process parser worker controller using `worker_exe` (`--role parser-worker`).
    #[must_use]
    pub fn new(worker_exe: PathBuf) -> Self {
        Self {
            worker_exe,
            request_timeout: DEFAULT_PARSER_WORKER_TIMEOUT,
            last_report: RwLock::new(None),
            session: Mutex::new(None),
        }
    }

    /// Overrides the per-request wall-clock timeout before killing the worker child.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Pre-spawns the sandboxed parser worker child and validates its initial `WorkerHello` frame.
    ///
    /// Calling `warmup()` before `Engine` self-sandboxes (which sets `allow_child_exec = false`)
    /// retains the live confined worker pipe across the engine's lifetime.
    pub fn warmup(&self) -> Result<SandboxReport, String> {
        let mut guard = self.session.lock();
        if let Some(ref existing) = *guard {
            return Ok(existing.report.clone());
        }
        let worker = self.spawn_and_handshake()?;
        let report = worker.report.clone();
        *self.last_report.write() = Some(report.clone());
        *guard = Some(worker);
        Ok(report)
    }

    fn spawn_and_handshake(&self) -> Result<PersistentParserChild, String> {
        let policy = SandboxPolicy::for_parser_worker(true);
        #[cfg(windows)]
        let (confined, stdin, mut stdout) = {
            let mut confined = spawn_windows_restricted_worker(
                &self.worker_exe,
                &[OsStr::new("--role"), OsStr::new("parser-worker")],
                None,
                &policy,
            )
            .map_err(|e| {
                format!(
                    "failed spawning restricted Windows parser worker '{}': {e}",
                    self.worker_exe.display()
                )
            })?;
            let stdin = confined
                .stdin
                .take()
                .ok_or_else(|| "parser worker stdin pipe unavailable".to_owned())?;
            let stdout = confined
                .stdout
                .take()
                .ok_or_else(|| "parser worker stdout pipe unavailable".to_owned())?;
            (confined, stdin, stdout)
        };
        #[cfg(not(windows))]
        let (mut confined, stdin, mut stdout) = {
            let mut cmd = Command::new(&self.worker_exe);
            cmd.arg("--role")
                .arg("parser-worker")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut confined = spawn_confined_child(&mut cmd, &policy).map_err(|e| {
                format!(
                    "failed spawning parser worker '{}': {e}",
                    self.worker_exe.display()
                )
            })?;
            let stdin = confined
                .child
                .stdin
                .take()
                .ok_or_else(|| "parser worker stdin pipe unavailable".to_owned())?;
            let stdout = confined
                .child
                .stdout
                .take()
                .ok_or_else(|| "parser worker stdout pipe unavailable".to_owned())?;
            (confined, stdin, stdout)
        };

        let (hello_tx, hello_rx) = mpsc::sync_channel(1);
        let (resp_tx, resp_rx) = mpsc::sync_channel(1);

        let reader_join = std::thread::Builder::new()
            .name("diskrete-parser-rx".to_owned())
            .spawn(move || {
                let first = read_envelope::<_, WorkerBootstrapHeader>(&mut stdout);
                if hello_tx.send(first).is_err() {
                    return;
                }
                loop {
                    match read_envelope::<_, WireResponseHeader>(&mut stdout) {
                        Ok(Some((hdr, blob))) => {
                            if resp_tx.send(Ok(Some((hdr, blob)))).is_err() {
                                break;
                            }
                        }
                        Ok(None) => {
                            let _ = resp_tx.send(Ok(None));
                            break;
                        }
                        Err(err) => {
                            let _ = resp_tx.send(Err(err));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("failed starting parser worker reader thread: {e}"))?;

        let hello_res = hello_rx.recv_timeout(self.request_timeout);
        let wire_report = match hello_res {
            Ok(Ok(Some((WorkerBootstrapHeader::Hello { report }, _)))) => report,
            Ok(Ok(None)) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err(
                    "parser worker exited before emitting WorkerHello (sandbox fail-closed)"
                        .to_owned(),
                );
            }
            Ok(Err(err)) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err(format!("malformed parser WorkerHello frame: {err}"));
            }
            Err(_) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err("timed out waiting for parser WorkerHello".to_owned());
            }
        };

        let mut merged = wire_report.into_sandbox_report(SandboxRole::ParserWorker);
        merged.job_object_applied |= confined.report.job_object_applied;
        merged.restricted_token_or_lpac |= confined.report.restricted_token_or_lpac;
        #[cfg(windows)]
        {
            // Cap Windows ParserWorker tier at BestEffort unless both token isolation and
            // AppContainer enforcement succeeded.
            if (!merged.restricted_token_or_lpac
                || confined.report.tier != SandboxTier::Enforced
                || !merged.mitigations_applied)
                && merged.tier == SandboxTier::Enforced
            {
                merged.tier = SandboxTier::BestEffort;
            }
        }
        if !confined.report.detail.is_empty() && !merged.detail.contains(&confined.report.detail) {
            if !merged.detail.is_empty() {
                merged.detail.push_str("; ");
            }
            merged.detail.push_str(&confined.report.detail);
        }

        let mut stdin = stdin;
        let (write_tx, write_rx) = mpsc::sync_channel::<ParserWriteJob>(1);
        let (write_done_tx, write_done_rx) = mpsc::sync_channel::<io::Result<()>>(1);
        let writer_join = match std::thread::Builder::new()
            .name("diskrete-parser-tx".to_owned())
            .spawn(move || {
                while let Ok(job) = write_rx.recv() {
                    let res = write_envelope(&mut stdin, &job.header, &job.blob);
                    let failed = res.is_err();
                    if write_done_tx.send(res).is_err() || failed {
                        break;
                    }
                }
                drop(stdin);
            }) {
            Ok(join) => join,
            Err(e) => {
                let _ = confined.terminate(1);
                let _ = confined.wait();
                let _ = reader_join.join();
                return Err(format!("failed starting parser worker writer thread: {e}"));
            }
        };

        Ok(PersistentParserChild {
            confined,
            write_tx: Some(write_tx),
            write_done_rx,
            writer_join: Some(writer_join),
            rx: resp_rx,
            reader_join: Some(reader_join),
            report: merged,
            force_kill: false,
        })
    }

    fn mark_worker_degraded(&self, reason: &str) {
        let mut w = self.last_report.write();
        if let Some(ref mut rep) = *w {
            rep.tier = SandboxTier::Degraded;
            rep.detail = reason.to_owned();
        } else {
            *w = Some(SandboxReport::empty(
                SandboxRole::ParserWorker,
                SandboxTier::Degraded,
                reason,
            ));
        }
    }

    fn exchange(
        &self,
        header: &WireRequestHeader,
        blob: &[u8],
    ) -> Result<(WireResponseHeader, Vec<u8>), String> {
        let mut guard = self.session.lock();
        for attempt in 0_u8..2 {
            if guard.is_none() {
                match self.spawn_and_handshake() {
                    Ok(worker) => {
                        *self.last_report.write() = Some(worker.report.clone());
                        *guard = Some(worker);
                    }
                    Err(err) => {
                        let msg = format!(
                            "parser worker unavailable (respawn failed; restart daemon if engine no-child-exec sandbox is active): {err}"
                        );
                        self.mark_worker_degraded(&msg);
                        return Err(msg);
                    }
                }
            }

            let Some(ref mut worker) = *guard else {
                return Err("parser worker session unavailable".to_owned());
            };

            let deadline = Instant::now().checked_add(self.request_timeout);
            let remaining = |dl: Option<Instant>, fallback: Duration| -> Duration {
                dl.map_or(fallback, |end| {
                    end.saturating_duration_since(Instant::now())
                })
            };

            let sent = match worker.write_tx.as_ref() {
                Some(tx) => tx.send(ParserWriteJob {
                    header: header.clone(),
                    blob: blob.to_vec(),
                }),
                None => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = "failed writing request to parser worker: stdin closed".to_owned();
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
            };
            if sent.is_err() {
                let dead = guard.take();
                drop(guard);
                drop(dead);
                if attempt == 0 {
                    guard = self.session.lock();
                    continue;
                }
                let msg =
                    "failed writing request to parser worker: writer thread exited".to_owned();
                self.mark_worker_degraded(&msg);
                return Err(msg);
            }

            let write_wait = remaining(deadline, self.request_timeout);
            match worker.write_done_rx.recv_timeout(write_wait) {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = format!("failed writing request to parser worker: {err}");
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
                Err(_) => {
                    worker.force_kill = true;
                    let _ = worker.confined.terminate(1);
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = "parser worker timed out writing request".to_owned();
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
            }

            let read_wait = remaining(deadline, self.request_timeout);
            match worker.rx.recv_timeout(read_wait) {
                Ok(Ok(Some(pair))) => return Ok(pair),
                Ok(Ok(None)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    if attempt == 0 {
                        guard = self.session.lock();
                        continue;
                    }
                    let msg = "parser worker closed stdout unexpectedly".to_owned();
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
                Ok(Err(err)) => {
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = format!("malformed response frame from parser worker: {err}");
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
                Err(_) => {
                    worker.force_kill = true;
                    let _ = worker.confined.terminate(1);
                    let dead = guard.take();
                    drop(guard);
                    drop(dead);
                    let msg = "parser worker timed out".to_owned();
                    self.mark_worker_degraded(&msg);
                    return Err(msg);
                }
            }
        }
        Err("parser worker exchange exhausted retries".to_owned())
    }
}

impl ParserBackend for OutOfProcessParserWorker {
    fn parse_torrent(&self, raw_bytes: &[u8]) -> Result<TorrentMetainfo, MetainfoError> {
        if raw_bytes.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
            return Err(MetainfoError::Bencode(BencodeError::InputTooLarge {
                limit: DEFAULT_MAX_TORRENT_FILE_BYTES,
            }));
        }
        let (hdr, blob) = self
            .exchange(&WireRequestHeader::ParseTorrent, raw_bytes)
            .map_err(|_| MetainfoError::InvalidInfoDict)?;
        match hdr {
            WireResponseHeader::Torrent(wire) => {
                reconstruct_metainfo(*wire, &blob, raw_bytes, false, None, None)
            }
            WireResponseHeader::MetainfoErr {
                code,
                limit,
                offset,
                message,
            } => Err(decode_metainfo_error(&code, limit, offset, &message)),
            _ => Err(MetainfoError::InvalidInfoDict),
        }
    }

    fn parse_bep9_metadata(
        &self,
        info_bytes: &[u8],
        expected_v1: Option<[u8; 20]>,
        expected_v2: Option<[u8; 32]>,
    ) -> Result<TorrentMetainfo, MetainfoError> {
        verify_raw_info_hashes(info_bytes, expected_v1, expected_v2)?;
        if info_bytes.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
            return Err(MetainfoError::Bencode(BencodeError::InputTooLarge {
                limit: DEFAULT_MAX_TORRENT_FILE_BYTES,
            }));
        }
        let (hdr, blob) = self
            .exchange(
                &WireRequestHeader::ParseBep9Metadata {
                    expected_v1,
                    expected_v2,
                },
                info_bytes,
            )
            .map_err(|_| MetainfoError::InvalidInfoDict)?;
        match hdr {
            WireResponseHeader::Torrent(wire) => {
                reconstruct_metainfo(*wire, &blob, info_bytes, true, expected_v1, expected_v2)
            }
            WireResponseHeader::MetainfoErr {
                code,
                limit,
                offset,
                message,
            } => Err(decode_metainfo_error(&code, limit, offset, &message)),
            _ => Err(MetainfoError::InvalidInfoDict),
        }
    }

    fn parse_rss_or_atom(
        &self,
        xml_bytes: &[u8],
        max_feed_bytes: usize,
    ) -> Result<Vec<RssFeedItem>, AutomationError> {
        if xml_bytes.len() > max_feed_bytes || xml_bytes.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
            return Err(AutomationError::FeedTooLarge {
                size: xml_bytes.len(),
                limit: max_feed_bytes,
            });
        }
        let (hdr, _) = self
            .exchange(
                &WireRequestHeader::ParseRssOrAtom { max_feed_bytes },
                xml_bytes,
            )
            .map_err(AutomationError::InvalidFeedXml)?;
        match hdr {
            WireResponseHeader::RssItems(items) => Ok(items),
            WireResponseHeader::AutomationErr {
                code,
                size,
                limit,
                message,
            } => Err(decode_automation_error(&code, size, limit, &message)),
            _ => Err(AutomationError::InvalidFeedXml(
                "unexpected parser worker response variant".to_owned(),
            )),
        }
    }

    fn inspect_archive_headers(
        &self,
        archive_bytes: &[u8],
        filename_hint: &str,
        limits: &ArchiveInspectLimits,
    ) -> Result<ArchiveListing, ArchiveInspectError> {
        if archive_bytes.len() > limits.max_input_bytes {
            return Err(ArchiveInspectError::InputTooLarge);
        }
        if archive_bytes.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
            return Err(ArchiveInspectError::InputTooLarge);
        }
        let (hdr, _) = self
            .exchange(
                &WireRequestHeader::InspectArchiveHeaders {
                    filename_hint: filename_hint.to_owned(),
                    limits: limits.clone(),
                },
                archive_bytes,
            )
            .map_err(ArchiveInspectError::MalformedArchive)?;
        match hdr {
            WireResponseHeader::Archive(listing) => Ok(listing),
            WireResponseHeader::ArchiveErr(err) => Err(err),
            _ => Err(ArchiveInspectError::MalformedArchive(
                "unexpected parser worker response variant".to_owned(),
            )),
        }
    }

    fn last_sandbox_report(&self) -> Option<SandboxReport> {
        self.last_report.read().clone()
    }
}

/// Entrypoint executed inside `diskreted --role parser-worker` before any Tokio runtime starts.
///
/// Hardens process memory/dumps, installs **fail-closed** `SandboxPolicy::for_parser_worker(true)`
/// confinement BEFORE reading any untrusted payload, emits the initial `WorkerHello` frame,
/// and serves bounded requests from `stdin` to `stdout`.
pub fn run_parser_worker_stdio() -> Result<(), String> {
    if let Err(err) = bt_sys::hygiene::harden_process_memory_and_dumps() {
        let _ = writeln!(
            io::stderr(),
            "parser worker warning: process hygiene incomplete: {err}"
        );
    }

    let report = apply_current_process_sandbox(&SandboxPolicy::for_parser_worker(true))
        .map_err(|e| format!("parser worker fail-closed OS sandbox failed: {e}"))?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    write_envelope(
        &mut writer,
        &WorkerBootstrapHeader::Hello {
            report: WireSandboxReport::from(&report),
        },
        &[],
    )
    .map_err(|e| format!("failed emitting parser WorkerHello: {e}"))?;

    // Persistent engine-owned parser worker: run until stdin EOF or framing error rather than
    // exiting voluntarily after an arbitrary request count (Engine sets allow_child_exec=false).
    loop {
        let frame = match read_envelope::<_, WireRequestHeader>(&mut reader) {
            Ok(Some(pair)) => pair,
            Ok(None) => return Ok(()),
            Err(err) => return Err(format!("invalid parser request frame: {err}")),
        };
        let (req_hdr, blob) = frame;
        let (resp_hdr, resp_blob) = dispatch_wire_request(req_hdr, &blob);
        write_envelope(&mut writer, &resp_hdr, &resp_blob)
            .map_err(|e| format!("failed writing parser response frame: {e}"))?;
    }
}

fn dispatch_wire_request(req: WireRequestHeader, blob: &[u8]) -> (WireResponseHeader, Vec<u8>) {
    match req {
        WireRequestHeader::ParseTorrent => {
            if blob.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
                return (
                    encode_metainfo_error(&MetainfoError::Bencode(BencodeError::InputTooLarge {
                        limit: DEFAULT_MAX_TORRENT_FILE_BYTES,
                    })),
                    Vec::new(),
                );
            }
            match bt_metainfo::parse_torrent(blob) {
                Ok(meta) => pack_metainfo_response(meta, blob, false),
                Err(err) => (encode_metainfo_error(&err), Vec::new()),
            }
        }
        WireRequestHeader::ParseBep9Metadata {
            expected_v1,
            expected_v2,
        } => {
            if blob.len() > DEFAULT_MAX_TORRENT_FILE_BYTES {
                return (
                    encode_metainfo_error(&MetainfoError::Bencode(BencodeError::InputTooLarge {
                        limit: DEFAULT_MAX_TORRENT_FILE_BYTES,
                    })),
                    Vec::new(),
                );
            }
            if let Err(err) = verify_raw_info_hashes(blob, expected_v1, expected_v2) {
                return (encode_metainfo_error(&err), Vec::new());
            }
            match bt_metainfo::parse_info_bytes(blob) {
                Ok(meta) => {
                    if let Err(err) =
                        verify_parsed_info_hashes(&meta.info_hashes, expected_v1, expected_v2)
                    {
                        (encode_metainfo_error(&err), Vec::new())
                    } else {
                        pack_metainfo_response(meta, blob, true)
                    }
                }
                Err(err) => (encode_metainfo_error(&err), Vec::new()),
            }
        }
        WireRequestHeader::ParseRssOrAtom { max_feed_bytes } => {
            match parse_rss_or_atom(blob, max_feed_bytes) {
                Ok(items) => (WireResponseHeader::RssItems(items), Vec::new()),
                Err(err) => (encode_automation_error(&err), Vec::new()),
            }
        }
        WireRequestHeader::InspectArchiveHeaders {
            filename_hint,
            limits,
        } => match inspect_archive_headers(blob, &filename_hint, &limits) {
            Ok(listing) => (WireResponseHeader::Archive(listing), Vec::new()),
            Err(err) => (WireResponseHeader::ArchiveErr(err), Vec::new()),
        },
    }
}

fn find_info_slice_offset(raw_torrent: &[u8], raw_info: &[u8]) -> Option<usize> {
    if raw_info.is_empty() || raw_info.len() > raw_torrent.len() {
        return None;
    }
    let key = b"4:info";
    for (idx, w) in raw_torrent.windows(key.len()).enumerate() {
        if w == key {
            let cand_start = idx.saturating_add(key.len());
            let cand_end = cand_start.saturating_add(raw_info.len());
            if raw_torrent.get(cand_start..cand_end) == Some(raw_info) {
                return Some(cand_start);
            }
        }
    }
    raw_torrent
        .windows(raw_info.len())
        .position(|w| w == raw_info)
}

fn pack_metainfo_response(
    meta: TorrentMetainfo,
    source_blob: &[u8],
    is_bep9: bool,
) -> (WireResponseHeader, Vec<u8>) {
    let info_len = meta.raw_info_bytes.len();
    let info_offset = if is_bep9 {
        Some(0)
    } else {
        find_info_slice_offset(source_blob, &meta.raw_info_bytes)
    };
    if !is_bep9 && info_offset.is_none() {
        return (
            encode_metainfo_error(&MetainfoError::InvalidInfoDict),
            Vec::new(),
        );
    }

    let v1_piece_hash_count = meta.v1_piece_hashes.len();
    let mut piece_layer_counts = Vec::with_capacity(meta.piece_layers.len());
    let mut total_layer_hashes = 0_usize;
    for (&root, hashes) in &meta.piece_layers {
        piece_layer_counts.push((root, hashes.len()));
        total_layer_hashes = total_layer_hashes.saturating_add(hashes.len());
    }

    let blob_len = v1_piece_hash_count
        .saturating_mul(20)
        .saturating_add(total_layer_hashes.saturating_mul(32));
    let mut out_blob = Vec::with_capacity(blob_len);
    for h in &meta.v1_piece_hashes {
        out_blob.extend_from_slice(h);
    }
    for hashes in meta.piece_layers.values() {
        for h in hashes {
            out_blob.extend_from_slice(h);
        }
    }

    let wire = WireTorrentMetainfo {
        version: match meta.version {
            TorrentVersion::V1 => "v1".to_owned(),
            TorrentVersion::V2 => "v2".to_owned(),
            TorrentVersion::Hybrid => "hybrid".to_owned(),
        },
        info_hash_v1: meta.info_hashes.v1().map(|h| h.0),
        info_hash_v2: meta.info_hashes.v2().map(|h| h.0),
        name: meta.name,
        is_single_file: meta.is_single_file,
        piece_length: meta.piece_length,
        total_size: meta.total_size,
        is_private: meta.is_private,
        files: meta
            .files
            .into_iter()
            .map(|f| WireFileEntry {
                path: f.path,
                length: f.length,
                offset: f.offset,
                is_pad: f.is_pad,
                is_executable: f.is_executable,
                is_hidden: f.is_hidden,
                symlink_target: f.symlink_target,
                pieces_root: f.pieces_root,
            })
            .collect(),
        v1_piece_hash_count,
        piece_layer_counts,
        tracker_tiers: meta.tracker_tiers,
        web_seeds: meta.web_seeds,
        http_seeds: meta.http_seeds,
        comment: meta.comment,
        created_by: meta.created_by,
        creation_date: meta.creation_date,
        info_offset,
        info_len,
    };

    (WireResponseHeader::Torrent(Box::new(wire)), out_blob)
}

fn verify_raw_info_hashes(
    raw_info: &[u8],
    expected_v1: Option<[u8; 20]>,
    expected_v2: Option<[u8; 32]>,
) -> Result<(), MetainfoError> {
    if let Some(exp_v1) = expected_v1 {
        let actual: [u8; 20] = Sha1::digest(raw_info).into();
        if actual != exp_v1 {
            return Err(MetainfoError::InvalidInfoDict);
        }
    }
    if let Some(exp_v2) = expected_v2 {
        let actual: [u8; 32] = Sha256::digest(raw_info).into();
        if actual != exp_v2 {
            return Err(MetainfoError::InvalidInfoDict);
        }
    }
    Ok(())
}

fn verify_parsed_info_hashes(
    parsed: &InfoHashSet,
    expected_v1: Option<[u8; 20]>,
    expected_v2: Option<[u8; 32]>,
) -> Result<(), MetainfoError> {
    if let Some(exp_v1) = expected_v1
        && parsed.v1().map(|h| h.0) != Some(exp_v1)
    {
        return Err(MetainfoError::InvalidInfoDict);
    }
    if let Some(exp_v2) = expected_v2
        && parsed.v2().map(|h| h.0) != Some(exp_v2)
    {
        return Err(MetainfoError::InvalidInfoDict);
    }
    Ok(())
}

fn reconstruct_metainfo(
    wire: WireTorrentMetainfo,
    hash_blob: &[u8],
    source_raw: &[u8],
    is_bep9: bool,
    expected_v1: Option<[u8; 20]>,
    expected_v2: Option<[u8; 32]>,
) -> Result<TorrentMetainfo, MetainfoError> {
    let raw_info_bytes = if is_bep9 {
        if wire.info_len != source_raw.len() {
            return Err(MetainfoError::InvalidInfoDict);
        }
        source_raw.to_vec()
    } else {
        let Some(off) = wire.info_offset else {
            return Err(MetainfoError::InvalidInfoDict);
        };
        let Some(end) = off.checked_add(wire.info_len) else {
            return Err(MetainfoError::InvalidInfoDict);
        };
        source_raw
            .get(off..end)
            .ok_or(MetainfoError::InvalidInfoDict)?
            .to_vec()
    };

    // SECURITY: Always re-verify raw info dictionary digests in the trusted parent process
    // against both the worker-declared hashes and caller-expected BEP 9 info-hashes.
    verify_raw_info_hashes(&raw_info_bytes, wire.info_hash_v1, wire.info_hash_v2)?;
    verify_raw_info_hashes(&raw_info_bytes, expected_v1, expected_v2)?;

    let version = match wire.version.as_str() {
        "v1" => TorrentVersion::V1,
        "v2" => TorrentVersion::V2,
        "hybrid" => TorrentVersion::Hybrid,
        _ => return Err(MetainfoError::InvalidInfoDict),
    };
    let info_hashes = match (version, wire.info_hash_v1, wire.info_hash_v2) {
        (TorrentVersion::V1, Some(v1), None) => InfoHashSet::V1(InfoHashV1(v1)),
        (TorrentVersion::V2, None, Some(v2)) => InfoHashSet::V2(InfoHashV2(v2)),
        (TorrentVersion::Hybrid, Some(v1), Some(v2)) => InfoHashSet::Hybrid {
            v1: InfoHashV1(v1),
            v2: InfoHashV2(v2),
        },
        _ => return Err(MetainfoError::InvalidInfoDict),
    };

    let mut cursor = 0_usize;
    let mut v1_piece_hashes = Vec::with_capacity(wire.v1_piece_hash_count.min(4_096));
    for _ in 0..wire.v1_piece_hash_count {
        let end = cursor
            .checked_add(20)
            .ok_or(MetainfoError::InvalidInfoDict)?;
        let slice = hash_blob
            .get(cursor..end)
            .ok_or(MetainfoError::InvalidInfoDict)?;
        let arr = <[u8; 20]>::try_from(slice).map_err(|_| MetainfoError::InvalidInfoDict)?;
        v1_piece_hashes.push(arr);
        cursor = end;
    }

    let mut piece_layers = BTreeMap::new();
    for (root, count) in wire.piece_layer_counts {
        let mut layer = Vec::with_capacity(count.min(4_096));
        for _ in 0..count {
            let end = cursor
                .checked_add(32)
                .ok_or(MetainfoError::InvalidInfoDict)?;
            let slice = hash_blob
                .get(cursor..end)
                .ok_or(MetainfoError::InvalidInfoDict)?;
            let arr = <[u8; 32]>::try_from(slice).map_err(|_| MetainfoError::InvalidInfoDict)?;
            layer.push(arr);
            cursor = end;
        }
        piece_layers.insert(root, layer);
    }

    if cursor != hash_blob.len() {
        return Err(MetainfoError::InvalidInfoDict);
    }

    let files = wire
        .files
        .into_iter()
        .map(|f| FileEntry {
            path: f.path,
            length: f.length,
            offset: f.offset,
            is_pad: f.is_pad,
            is_executable: f.is_executable,
            is_hidden: f.is_hidden,
            symlink_target: f.symlink_target,
            pieces_root: f.pieces_root,
        })
        .collect();

    Ok(TorrentMetainfo {
        version,
        info_hashes,
        name: wire.name,
        is_single_file: wire.is_single_file,
        piece_length: wire.piece_length,
        total_size: wire.total_size,
        is_private: wire.is_private,
        files,
        v1_piece_hashes,
        piece_layers,
        tracker_tiers: wire.tracker_tiers,
        web_seeds: wire.web_seeds,
        http_seeds: wire.http_seeds,
        comment: wire.comment,
        created_by: wire.created_by,
        creation_date: wire.creation_date,
        raw_info_bytes,
    })
}

fn encode_metainfo_error(err: &MetainfoError) -> WireResponseHeader {
    let (code, limit, offset) = match err {
        MetainfoError::Bencode(be) => match be {
            BencodeError::UnexpectedEof => ("bencode_eof", None, None),
            BencodeError::InvalidSyntax { offset } => ("bencode_syntax", None, Some(*offset)),
            BencodeError::DepthLimitExceeded { limit } => ("bencode_depth", Some(*limit), None),
            BencodeError::TokenLimitExceeded { limit } => ("bencode_tokens", Some(*limit), None),
            BencodeError::InputTooLarge { limit } => ("bencode_too_large", Some(*limit), None),
            BencodeError::IntegerOverflow => ("bencode_int_overflow", None, None),
            BencodeError::NonCanonicalInteger => ("bencode_noncanon_int", None, None),
            BencodeError::NonCanonicalStringLength => ("bencode_noncanon_str", None, None),
            BencodeError::UnsortedDictKeys => ("bencode_unsorted", None, None),
            BencodeError::DuplicateDictKey => ("bencode_dup_key", None, None),
            BencodeError::TrailingBytes => ("bencode_trailing", None, None),
        },
        MetainfoError::InvalidInfoDict => ("invalid_info_dict", None, None),
        MetainfoError::InvalidV2Layout(_) => ("invalid_v2_layout", None, None),
        MetainfoError::InvalidMagnet(_) => ("invalid_magnet", None, None),
        MetainfoError::UnsafePath(_) => ("unsafe_path", None, None),
        MetainfoError::PathDepthExceeded { limit } => ("path_depth", Some(*limit), None),
    };
    WireResponseHeader::MetainfoErr {
        code: code.to_owned(),
        limit,
        offset,
        message: err.to_string(),
    }
}

fn decode_metainfo_error(
    code: &str,
    limit: Option<usize>,
    offset: Option<usize>,
    message: &str,
) -> MetainfoError {
    match code {
        "bencode_eof" => MetainfoError::Bencode(BencodeError::UnexpectedEof),
        "bencode_syntax" => MetainfoError::Bencode(BencodeError::InvalidSyntax {
            offset: offset.unwrap_or(0),
        }),
        "bencode_depth" => MetainfoError::Bencode(BencodeError::DepthLimitExceeded {
            limit: limit.unwrap_or(64),
        }),
        "bencode_tokens" => MetainfoError::Bencode(BencodeError::TokenLimitExceeded {
            limit: limit.unwrap_or(2_500_000),
        }),
        "bencode_too_large" => MetainfoError::Bencode(BencodeError::InputTooLarge {
            limit: limit.unwrap_or(DEFAULT_MAX_TORRENT_FILE_BYTES),
        }),
        "bencode_int_overflow" => MetainfoError::Bencode(BencodeError::IntegerOverflow),
        "bencode_noncanon_int" => MetainfoError::Bencode(BencodeError::NonCanonicalInteger),
        "bencode_noncanon_str" => MetainfoError::Bencode(BencodeError::NonCanonicalStringLength),
        "bencode_unsorted" => MetainfoError::Bencode(BencodeError::UnsortedDictKeys),
        "bencode_dup_key" => MetainfoError::Bencode(BencodeError::DuplicateDictKey),
        "bencode_trailing" => MetainfoError::Bencode(BencodeError::TrailingBytes),
        "invalid_v2_layout" => MetainfoError::InvalidV2Layout(message.to_owned()),
        "invalid_magnet" => MetainfoError::InvalidMagnet(message.to_owned()),
        "unsafe_path" => MetainfoError::UnsafePath(message.to_owned()),
        "path_depth" => MetainfoError::PathDepthExceeded {
            limit: limit.unwrap_or(64),
        },
        _ => MetainfoError::InvalidInfoDict,
    }
}

fn encode_automation_error(err: &AutomationError) -> WireResponseHeader {
    let (code, size, limit, message) = match err {
        AutomationError::FeedTooLarge { size, limit } => {
            ("feed_too_large", Some(*size), Some(*limit), err.to_string())
        }
        AutomationError::UnsafeXmlRejected(msg) => ("unsafe_xml", None, None, msg.clone()),
        AutomationError::InvalidFeedXml(msg) => ("invalid_xml", None, None, msg.clone()),
        _ => ("invalid_xml", None, None, err.to_string()),
    };
    WireResponseHeader::AutomationErr {
        code: code.to_owned(),
        size,
        limit,
        message,
    }
}

fn decode_automation_error(
    code: &str,
    size: Option<usize>,
    limit: Option<usize>,
    message: &str,
) -> AutomationError {
    match code {
        "feed_too_large" => AutomationError::FeedTooLarge {
            size: size.unwrap_or(0),
            limit: limit.unwrap_or(0),
        },
        "unsafe_xml" => AutomationError::UnsafeXmlRejected(message.to_owned()),
        _ => AutomationError::InvalidFeedXml(message.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H6_MARKER_PREFIX: &str = "diskrete-h6-stalled-parser-";

    #[test]
    #[ignore]
    fn h6_stalled_parser_child_helper() {
        let should_stall = std::env::current_dir()
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.starts_with(H6_MARKER_PREFIX))
            })
            .unwrap_or(false);
        if !should_stall {
            return;
        }
        std::thread::sleep(Duration::from_secs(15));
    }

    #[test]
    fn h6_stalled_child_write_envelope_times_out_within_request_timeout() {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe failed: {e}"));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let marker_dir =
            std::env::temp_dir().join(format!("{H6_MARKER_PREFIX}{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&marker_dir)
            .unwrap_or_else(|e| panic!("create_dir_all failed: {e}"));

        let policy = SandboxPolicy::for_parser_worker(false);
        #[cfg(windows)]
        let (confined, mut stdin, mut stdout) = {
            let mut confined = spawn_windows_restricted_worker(
                &exe,
                &[
                    OsStr::new("--ignored"),
                    OsStr::new("--exact"),
                    OsStr::new("parser_worker::tests::h6_stalled_parser_child_helper"),
                ],
                Some(&marker_dir),
                &policy,
            )
            .unwrap_or_else(|e| panic!("spawn_windows_restricted_worker failed: {e}"));
            let stdin = confined
                .stdin
                .take()
                .unwrap_or_else(|| panic!("missing stdin"));
            let stdout = confined
                .stdout
                .take()
                .unwrap_or_else(|| panic!("missing stdout"));
            (confined, stdin, stdout)
        };
        #[cfg(not(windows))]
        let (confined, mut stdin, mut stdout) = {
            let mut cmd = Command::new(&exe);
            cmd.args([
                "--ignored",
                "--exact",
                "parser_worker::tests::h6_stalled_parser_child_helper",
            ])
            .current_dir(&marker_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            let mut confined = spawn_confined_child(&mut cmd, &policy)
                .unwrap_or_else(|e| panic!("spawn_confined_child failed: {e}"));
            let stdin = confined
                .child
                .stdin
                .take()
                .unwrap_or_else(|| panic!("missing stdin"));
            let stdout = confined
                .child
                .stdout
                .take()
                .unwrap_or_else(|| panic!("missing stdout"));
            (confined, stdin, stdout)
        };

        let (resp_tx, resp_rx) = mpsc::sync_channel(1);
        let reader_join = std::thread::Builder::new()
            .name("test-h6-parser-rx".to_owned())
            .spawn(move || {
                let res = read_envelope::<_, WireResponseHeader>(&mut stdout);
                let _ = resp_tx.send(res);
            })
            .unwrap_or_else(|e| panic!("spawn reader failed: {e}"));

        let (write_tx, write_rx) = mpsc::sync_channel::<ParserWriteJob>(1);
        let (write_done_tx, write_done_rx) = mpsc::sync_channel::<io::Result<()>>(1);
        let writer_join = std::thread::Builder::new()
            .name("test-h6-parser-tx".to_owned())
            .spawn(move || {
                while let Ok(job) = write_rx.recv() {
                    let res = write_envelope(&mut stdin, &job.header, &job.blob);
                    let failed = res.is_err();
                    if write_done_tx.send(res).is_err() || failed {
                        break;
                    }
                }
                drop(stdin);
            })
            .unwrap_or_else(|e| panic!("spawn writer failed: {e}"));

        let report = confined.report.clone();
        let child = PersistentParserChild {
            confined,
            write_tx: Some(write_tx),
            write_done_rx,
            writer_join: Some(writer_join),
            rx: resp_rx,
            reader_join: Some(reader_join),
            report,
            force_kill: false,
        };

        let worker = OutOfProcessParserWorker::new(exe).with_timeout(Duration::from_millis(150));
        *worker.session.lock() = Some(child);

        // Exceed OS pipe buffer (4 KiB Windows / 64 KiB Unix) so `write_envelope` blocks.
        let large_blob = vec![0x41_u8; 512 * 1024];
        let started = Instant::now();
        let res = worker.exchange(&WireRequestHeader::ParseTorrent, &large_blob);
        let elapsed = started.elapsed();

        let _ = std::fs::remove_dir_all(&marker_dir);
        assert!(
            res.is_err(),
            "stalled child must fail with timeout, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "stalled write_envelope must time out promptly near 150ms, took {elapsed:?}"
        );
        assert!(worker.session.lock().is_none());
        assert_eq!(
            worker.last_sandbox_report().map(|r| r.tier),
            Some(SandboxTier::Degraded)
        );
    }
}
