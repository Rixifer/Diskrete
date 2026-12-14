//! Single-actor async adapter driving [`StandardUtpMux`] over
//! `Box<dyn bt_net::TransportDatagram>` and `Arc<dyn bt_sim::Clock>`.
//!
//! Strictly contains zero OS/Tokio sockets: all network I/O flows exclusively
//! through `bt-net`'s fail-closed `TransportDatagram` boundary.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;

use bt_net::{NetError, TargetEndpoint, TransportDatagram};
use bt_sim::Clock;
use tokio::sync::{Mutex, mpsc, oneshot, watch};

use crate::conn::{ConnState, ConnStats};
use crate::mux::{MuxStats, StandardUtpMux, UtpConfig};
use crate::{UtpConnId, UtpError, UtpMetrics, UtpMux, UtpPollEvent};

/// Default bounded command queue capacity for [`UtpSocketActor`].
const ACTOR_CMD_QUEUE_CAP: usize = 512;
/// Default bounded inbound accept queue capacity.
const ACCEPT_QUEUE_CAP: usize = 256;
/// Maximum UDP receive datagram buffer size (`16 KiB`).
const UDP_RX_BUF_BYTES: usize = 16 * 1024;
/// Idle fallback sleep when no connection timers are armed (`100 ms`).
const IDLE_TIMER_WAIT_US: u64 = 100_000;
/// Maximum retained terminal error entries so `terminal_errors` cannot grow unbounded.
const MAX_TERMINAL_ERRORS: usize = 4_096;

/// Classification of UDP send errors surfaced by `bt-net::TransportDatagram::send_to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpSendErrorKind {
    /// Local send buffer full (`EWOULDBLOCK` / `ENOBUFS` / `WSAENOBUFS`): retry without collapsing `cwnd`.
    WouldBlockOrEnobufs,
    /// Datagram exceeded link/interface MTU (`EMSGSIZE` / `WSAEMSGSIZE` / `MtuExceeded`).
    MsgTooLong,
    /// `NetworkCompartment` closed or VPN kill-switch engaged: fail-closed shutdown.
    CompartmentDown,
    /// Other transient error (e.g., ICMP port unreachable).
    Transient,
}

/// Classifies a [`NetError`] returned by `TransportDatagram::send_to`.
#[must_use]
pub fn classify_udp_send_error(err: &NetError) -> UdpSendErrorKind {
    match err {
        NetError::WouldBlock => UdpSendErrorKind::WouldBlockOrEnobufs,
        NetError::CompartmentClosed { .. } | NetError::KillSwitchEngaged { .. } => {
            UdpSendErrorKind::CompartmentDown
        }
        NetError::Io { kind, message } => {
            let lower = message.to_ascii_lowercase();
            if *kind == ErrorKind::WouldBlock
                || lower.contains("enobufs")
                || lower.contains("no buffer space")
                || lower.contains("would block")
                || lower.contains("os error 105")
                || lower.contains("os error 55")
                || lower.contains("os error 10055")
                || lower.contains("os error 10035")
            {
                UdpSendErrorKind::WouldBlockOrEnobufs
            } else if lower.contains("emsgsize")
                || lower.contains("message too long")
                || lower.contains("mtuexceeded")
                || lower.contains("os error 90")
                || lower.contains("os error 40")
                || lower.contains("os error 10040")
            {
                UdpSendErrorKind::MsgTooLong
            } else {
                UdpSendErrorKind::Transient
            }
        }
        _ => UdpSendErrorKind::Transient,
    }
}

enum ActorCmd {
    Connect {
        remote: SocketAddr,
        reply: oneshot::Sender<Result<UtpConnId, UtpError>>,
    },
    Send {
        id: UtpConnId,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<usize, UtpError>>,
    },
    Recv {
        id: UtpConnId,
        max_len: usize,
        reply: oneshot::Sender<Result<Vec<u8>, UtpError>>,
    },
    Close {
        id: UtpConnId,
        wait_closed: bool,
        reply: oneshot::Sender<Result<(), UtpError>>,
    },
    Forget {
        id: UtpConnId,
        reply: oneshot::Sender<()>,
    },
    Metrics {
        id: UtpConnId,
        reply: oneshot::Sender<Option<UtpMetrics>>,
    },
    ConnStats {
        id: UtpConnId,
        reply: oneshot::Sender<Option<ConnStats>>,
    },
    MuxStats {
        reply: oneshot::Sender<MuxStats>,
    },
    ReplaceSocket {
        udp: Box<dyn TransportDatagram>,
        reply: oneshot::Sender<Result<SocketAddr, NetError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// The actor's UDP socket as seen by its handles.
#[derive(Clone, Copy)]
struct SocketState {
    /// Address of the current socket, or of the last one while `up` is `false`.
    local_addr: SocketAddr,
    up: bool,
}

struct PendingSend {
    data: Vec<u8>,
    reply: oneshot::Sender<Result<usize, UtpError>>,
}

struct PendingRecv {
    max_len: usize,
    reply: oneshot::Sender<Result<Vec<u8>, UtpError>>,
}

/// Async handle to a running single-actor [`UtpSocketActor`].
#[derive(Clone)]
pub struct UtpActorHandle {
    cmd_tx: mpsc::Sender<ActorCmd>,
    accept_rx: Arc<Mutex<mpsc::Receiver<(UtpConnId, SocketAddr)>>>,
    socket: watch::Receiver<SocketState>,
}

impl UtpActorHandle {
    /// Returns the bound local socket address of the underlying `TransportDatagram` (the most
    /// recent one, if the socket is currently lost).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.socket.borrow().local_addr
    }

    /// Returns `true` while the actor is running and owns a usable UDP socket.
    #[must_use]
    pub fn is_socket_up(&self) -> bool {
        !self.cmd_tx.is_closed() && self.socket.borrow().up
    }

    /// Resolves once a recoverable actor has lost its socket and parked. Resolves to `false` if
    /// the actor exited instead, in which case there is nothing left to hand a socket to.
    pub async fn socket_lost(&self) -> bool {
        let mut socket = self.socket.clone();
        socket.wait_for(|state| !state.up).await.is_ok()
    }

    /// Hands a parked actor (see [`UtpSocketActor::spawn_recoverable`]) the socket to continue
    /// on and returns its local address. Refused while the actor still owns a live socket.
    pub async fn replace_socket(
        &self,
        udp: Box<dyn TransportDatagram>,
    ) -> Result<SocketAddr, NetError> {
        let stopped = || NetError::CompartmentClosed {
            reason: "uTP actor stopped".to_owned(),
        };
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::ReplaceSocket { udp, reply: tx })
            .await
            .map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }

    /// Initiates a uTP connection to `remote` and resolves once the handshake completes.
    pub async fn connect(&self, remote: SocketAddr) -> Result<UtpConnId, UtpError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Connect { remote, reply: tx })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        rx.await.map_err(|_| UtpError::ConnectionReset)?
    }

    /// Accepts the next incoming uTP connection, returning `None` once shut down.
    pub async fn accept(&self) -> Option<(UtpConnId, SocketAddr)> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await
    }

    /// Sends a slice of bytes on `id`, awaiting `Writable` backpressure if the TX buffer is full.
    pub async fn send(&self, id: UtpConnId, data: &[u8]) -> Result<usize, UtpError> {
        if data.is_empty() {
            return Ok(0);
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Send {
                id,
                data: data.to_vec(),
                reply: tx,
            })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        rx.await.map_err(|_| UtpError::ConnectionReset)?
    }

    /// Writes the entire `data` slice reliably across one or more `send` calls.
    pub async fn send_all(&self, id: UtpConnId, data: &[u8]) -> Result<(), UtpError> {
        let mut offset = 0_usize;
        while offset < data.len() {
            let chunk_end = offset.saturating_add(64 * 1024).min(data.len());
            let slice = data.get(offset..chunk_end).unwrap_or(&[]);
            let written = self.send(id, slice).await?;
            if written == 0 {
                return Err(UtpError::InvalidState);
            }
            offset = offset.saturating_add(written);
        }
        Ok(())
    }

    /// Reads up to `out.len()` bytes from `id`, returning `Ok(0)` at clean EOF.
    pub async fn recv(&self, id: UtpConnId, out: &mut [u8]) -> Result<usize, UtpError> {
        if out.is_empty() {
            return Ok(0);
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Recv {
                id,
                max_len: out.len(),
                reply: tx,
            })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        let chunk = rx.await.map_err(|_| UtpError::ConnectionReset)??;
        let copy_len = chunk.len().min(out.len());
        if let (Some(dst), Some(src)) = (out.get_mut(..copy_len), chunk.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        Ok(copy_len)
    }

    /// Initiates graceful stream shutdown (`ST_FIN`), returning immediately once queued.
    pub async fn close(&self, id: UtpConnId) -> Result<(), UtpError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Close {
                id,
                wait_closed: false,
                reply: tx,
            })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        rx.await.map_err(|_| UtpError::ConnectionReset)?
    }

    /// Initiates graceful shutdown (`ST_FIN`) and waits until the peer acknowledges closure.
    pub async fn close_and_wait(&self, id: UtpConnId) -> Result<(), UtpError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Close {
                id,
                wait_closed: true,
                reply: tx,
            })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        rx.await.map_err(|_| UtpError::ConnectionReset)?
    }

    /// Drops `id` locally inside the uTP mux without emitting `ST_FIN` or `ST_RESET`.
    pub async fn forget(&self, id: UtpConnId) -> Result<(), UtpError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Forget { id, reply: tx })
            .await
            .map_err(|_| UtpError::ConnectionReset)?;
        rx.await.map_err(|_| UtpError::ConnectionReset)?;
        Ok(())
    }

    /// Fetches a live `UtpMetrics` snapshot for `id`.
    pub async fn metrics(&self, id: UtpConnId) -> Option<UtpMetrics> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Metrics { id, reply: tx })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Fetches per-connection diagnostic counters for `id`.
    pub async fn conn_stats(&self, id: UtpConnId) -> Option<ConnStats> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::ConnStats { id, reply: tx })
            .await
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Fetches mux-wide counters.
    pub async fn mux_stats(&self) -> Option<MuxStats> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::MuxStats { reply: tx })
            .await
            .ok()?;
        rx.await.ok()
    }

    /// Shuts down the background uTP actor task cleanly.
    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ActorCmd::Shutdown { reply: tx })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

/// Single-actor driver binding [`StandardUtpMux`] to `bt-net::TransportDatagram` + `bt-sim::Clock`.
pub struct UtpSocketActor {
    mux: StandardUtpMux,
    /// `None` only while a recoverable actor is parked waiting for a replacement socket.
    udp: Option<Box<dyn TransportDatagram>>,
    recoverable: bool,
    socket_tx: watch::Sender<SocketState>,
    clock: Arc<dyn Clock>,
    cmd_rx: mpsc::Receiver<ActorCmd>,
    accept_tx: mpsc::Sender<(UtpConnId, SocketAddr)>,
    pending_connects: HashMap<u32, oneshot::Sender<Result<UtpConnId, UtpError>>>,
    pending_sends: HashMap<u32, VecDeque<PendingSend>>,
    pending_recvs: HashMap<u32, VecDeque<PendingRecv>>,
    pending_closes: HashMap<u32, Vec<oneshot::Sender<Result<(), UtpError>>>>,
    terminal_errors: HashMap<u32, UtpError>,
    terminal_errors_fifo: VecDeque<u32>,
    readable_conns: HashSet<u32>,
    recv_scratch: Vec<u8>,
}

impl UtpSocketActor {
    /// Spawns a single-actor Tokio task owning `udp` and `StandardUtpMux`.
    ///
    /// The actor exits when the compartment shuts the socket down (VPN kill switch engaged or
    /// compartment closed).
    pub fn spawn(
        udp: Box<dyn TransportDatagram>,
        clock: Arc<dyn Clock>,
        config: UtpConfig,
    ) -> Result<(UtpActorHandle, tokio::task::JoinHandle<()>), NetError> {
        Self::spawn_inner(udp, clock, config, false)
    }

    /// Like [`Self::spawn`], but the actor outlives its socket.
    ///
    /// When the compartment shuts the socket down, every connection is reset and the actor parks:
    /// it sends and receives nothing and fails new connects until
    /// [`UtpActorHandle::replace_socket`] supplies a socket bound under the current compartment
    /// state. Existing handles stay valid across the replacement.
    pub fn spawn_recoverable(
        udp: Box<dyn TransportDatagram>,
        clock: Arc<dyn Clock>,
        config: UtpConfig,
    ) -> Result<(UtpActorHandle, tokio::task::JoinHandle<()>), NetError> {
        Self::spawn_inner(udp, clock, config, true)
    }

    fn spawn_inner(
        udp: Box<dyn TransportDatagram>,
        clock: Arc<dyn Clock>,
        config: UtpConfig,
        recoverable: bool,
    ) -> Result<(UtpActorHandle, tokio::task::JoinHandle<()>), NetError> {
        let mux = StandardUtpMux::try_new(config).map_err(|e| NetError::Io {
            kind: ErrorKind::Other,
            message: format!("uTP CSPRNG init failed: {e}"),
        })?;
        let local_addr = udp.local_addr()?;
        let (cmd_tx, cmd_rx) = mpsc::channel(ACTOR_CMD_QUEUE_CAP);
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE_CAP);
        let (socket_tx, socket_rx) = watch::channel(SocketState {
            local_addr,
            up: true,
        });

        let actor = Self {
            mux,
            udp: Some(udp),
            recoverable,
            socket_tx,
            clock,
            cmd_rx,
            accept_tx,
            pending_connects: HashMap::new(),
            pending_sends: HashMap::new(),
            pending_recvs: HashMap::new(),
            pending_closes: HashMap::new(),
            terminal_errors: HashMap::new(),
            terminal_errors_fifo: VecDeque::new(),
            readable_conns: HashSet::new(),
            recv_scratch: Vec::new(),
        };

        let join = tokio::spawn(actor.run());
        let handle = UtpActorHandle {
            cmd_tx,
            accept_rx: Arc::new(Mutex::new(accept_rx)),
            socket: socket_rx,
        };
        Ok((handle, join))
    }

    async fn run(mut self) {
        let mut rx_buf = vec![0_u8; UDP_RX_BUF_BYTES];

        loop {
            self.prune_abandoned_connects();
            let Some(udp) = self.udp.as_deref() else {
                // Parked without a socket: keep answering callers, send and receive nothing.
                match self.cmd_rx.recv().await {
                    Some(ActorCmd::Shutdown { reply }) => {
                        let _ = reply.send(());
                        break;
                    }
                    Some(cmd) => self.handle_command(cmd),
                    None => break,
                }
                continue;
            };

            if !Self::drain_outbound(&mut self.mux, udp, &*self.clock).await {
                if self.on_socket_lost() {
                    continue;
                }
                break;
            }

            let now_us = self.clock.now_us();
            let wake_deadline = self
                .mux
                .next_deadline_us()
                .unwrap_or_else(|| now_us.saturating_add(IDLE_TIMER_WAIT_US))
                .max(now_us.saturating_add(100));

            tokio::select! {
                cmd_opt = self.cmd_rx.recv() => {
                    match cmd_opt {
                        Some(ActorCmd::Shutdown { reply }) => {
                            self.fail_all_waiters(UtpError::ConnectionReset);
                            let _ = reply.send(());
                            break;
                        }
                        Some(cmd) => {
                            self.handle_command(cmd);
                        }
                        None => {
                            self.fail_all_waiters(UtpError::ConnectionReset);
                            break;
                        }
                    }
                }
                recv_res = udp.recv_from(&mut rx_buf) => {
                    match recv_res {
                        Ok((n, from)) => {
                            if let Some(pkt) = rx_buf.get(..n) {
                                let t = self.clock.now_us();
                                if let Ok(events) = self.mux.on_udp_packet(from, pkt, t) {
                                    self.dispatch_events(events);
                                }
                            }
                        }
                        Err(err) => {
                            if matches!(
                                classify_udp_send_error(&err),
                                UdpSendErrorKind::CompartmentDown
                            ) && !self.on_socket_lost()
                            {
                                break;
                            }
                        }
                    }
                }
                _ = self.clock.sleep_until_us(wake_deadline) => {
                    let t = self.clock.now_us();
                    let events = self.mux.on_tick(t);
                    self.dispatch_events(events);
                }
            }
        }
    }

    /// Reacts to the compartment shutting the socket down. Returns `false` when the actor must
    /// exit, `true` when it has parked to wait for [`ActorCmd::ReplaceSocket`].
    fn on_socket_lost(&mut self) -> bool {
        self.fail_all_waiters(UtpError::ConnectionReset);
        if !self.recoverable {
            return false;
        }
        // SECURITY: connections made over the dead socket must not resume on its replacement
        // (that would carry them across a kill-switch teardown), so all mux state is discarded.
        let Ok(next_mux) = self.mux.try_successor() else {
            return false;
        };
        self.mux = next_mux;
        self.terminal_errors.clear();
        self.terminal_errors_fifo.clear();
        self.readable_conns.clear();
        self.udp = None;
        self.socket_tx.send_modify(|state| state.up = false);
        true
    }

    fn handle_command(&mut self, cmd: ActorCmd) {
        let now_us = self.clock.now_us();
        match cmd {
            ActorCmd::Connect { remote, reply } => {
                if reply.is_closed() {
                    return;
                }
                if self.udp.is_none() {
                    let _ = reply.send(Err(UtpError::ConnectionReset));
                    return;
                }
                match self.mux.connect(remote, now_us) {
                    Ok(id) => {
                        self.pending_connects.insert(id.0, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            ActorCmd::ReplaceSocket { udp, reply } => {
                let res = if self.udp.is_some() {
                    Err(NetError::PolicyRejected(
                        "uTP socket is still live; only a lost socket can be replaced".to_owned(),
                    ))
                } else {
                    match udp.local_addr() {
                        Ok(local_addr) => {
                            self.udp = Some(udp);
                            self.socket_tx.send_modify(|state| {
                                state.local_addr = local_addr;
                                state.up = true;
                            });
                            Ok(local_addr)
                        }
                        Err(err) => Err(err),
                    }
                };
                let _ = reply.send(res);
            }
            ActorCmd::Send { id, data, reply } => {
                if reply.is_closed() {
                    return;
                }
                if let Some(err) = self.terminal_errors.get(&id.0).cloned() {
                    let _ = reply.send(Err(err));
                    return;
                }
                match self.mux.send(id, &data, now_us) {
                    Ok(n) => {
                        let _ = reply.send(Ok(n));
                    }
                    Err(UtpError::BufferFull) => {
                        self.pending_sends
                            .entry(id.0)
                            .or_default()
                            .push_back(PendingSend { data, reply });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            ActorCmd::Recv { id, max_len, reply } => {
                if reply.is_closed() {
                    return;
                }
                if max_len == 0 {
                    let _ = reply.send(Ok(Vec::new()));
                    return;
                }
                match self.try_recv_from_mux(id, max_len) {
                    Ok(data) if !data.is_empty() => {
                        let _ = reply.send(Ok(data));
                    }
                    Ok(_) => {
                        if let Some(err) = self.terminal_errors.remove(&id.0) {
                            let _ = reply.send(Err(err));
                        } else if self.mux.is_remote_eof(id)
                            || self.mux.conn_state(id) == Some(ConnState::Closed)
                            || self.mux.conn_state(id).is_none()
                        {
                            let _ = reply.send(Ok(Vec::new()));
                        } else {
                            self.pending_recvs
                                .entry(id.0)
                                .or_default()
                                .push_back(PendingRecv { max_len, reply });
                        }
                    }
                    Err(UtpError::InvalidState) => {
                        if let Some(err) = self.terminal_errors.remove(&id.0) {
                            let _ = reply.send(Err(err));
                        } else {
                            let _ = reply.send(Ok(Vec::new()));
                        }
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            ActorCmd::Close {
                id,
                wait_closed,
                reply,
            } => {
                let res = self.mux.close(id, now_us);
                if wait_closed
                    && res.is_ok()
                    && self
                        .mux
                        .conn_state(id)
                        .is_some_and(|s| s != ConnState::Closed)
                {
                    self.pending_closes.entry(id.0).or_default().push(reply);
                } else {
                    let _ = reply.send(res);
                }
            }
            ActorCmd::Forget { id, reply } => {
                let _ = self.mux.forget_connection(id);
                if let Some(tx) = self.pending_connects.remove(&id.0) {
                    let _ = tx.send(Err(UtpError::ConnectionReset));
                }
                if let Some(queue) = self.pending_sends.remove(&id.0) {
                    for waiter in queue {
                        let _ = waiter.reply.send(Err(UtpError::ConnectionReset));
                    }
                }
                if let Some(queue) = self.pending_recvs.remove(&id.0) {
                    for waiter in queue {
                        let _ = waiter.reply.send(Ok(Vec::new()));
                    }
                }
                if let Some(waiters) = self.pending_closes.remove(&id.0) {
                    for tx in waiters {
                        let _ = tx.send(Ok(()));
                    }
                }
                let _ = self.terminal_errors.remove(&id.0);
                self.readable_conns.remove(&id.0);
                let _ = reply.send(());
            }
            ActorCmd::Metrics { id, reply } => {
                let _ = reply.send(self.mux.metrics(id));
            }
            ActorCmd::ConnStats { id, reply } => {
                let _ = reply.send(self.mux.conn_stats(id));
            }
            ActorCmd::MuxStats { reply } => {
                let _ = reply.send(self.mux.mux_stats());
            }
            ActorCmd::Shutdown { reply } => {
                let _ = reply.send(());
            }
        }
    }

    fn dispatch_events(&mut self, events: Vec<UtpPollEvent>) {
        let now_us = self.clock.now_us();
        for ev in events {
            match ev {
                UtpPollEvent::IncomingAccepted(id, remote) => {
                    if self.accept_tx.try_send((id, remote)).is_err() {
                        self.mux.abort_rejected_inbound(id, now_us);
                    }
                }
                UtpPollEvent::Connected(id) => {
                    if let Some(tx) = self.pending_connects.remove(&id.0)
                        && tx.send(Ok(id)).is_err()
                    {
                        let _ = self.mux.forget_connection(id);
                    }
                }
                UtpPollEvent::Writable(id) => {
                    self.flush_pending_sends(id, now_us);
                }
                UtpPollEvent::Readable(id) => {
                    if self.mux.conn_state(id).is_some() {
                        self.readable_conns.insert(id.0);
                        self.flush_pending_recvs(id);
                    }
                }
                UtpPollEvent::Closed(id) => {
                    if let Some(tx) = self.pending_connects.remove(&id.0) {
                        let _ = tx.send(Err(UtpError::ConnectionReset));
                    }
                    self.flush_pending_recvs(id);
                    if let Some(queue) = self.pending_recvs.remove(&id.0) {
                        for waiter in queue {
                            let _ = waiter.reply.send(Ok(Vec::new()));
                        }
                    }
                    if let Some(queue) = self.pending_sends.remove(&id.0) {
                        for waiter in queue {
                            let _ = waiter.reply.send(Err(UtpError::InvalidState));
                        }
                    }
                    if let Some(waiters) = self.pending_closes.remove(&id.0) {
                        for tx in waiters {
                            let _ = tx.send(Ok(()));
                        }
                    }
                }
                UtpPollEvent::Error(id, err) => {
                    if let Some(tx) = self.pending_connects.remove(&id.0) {
                        let _ = tx.send(Err(err.clone()));
                    }
                    self.flush_pending_recvs(id);
                    if let Some(queue) = self.pending_recvs.remove(&id.0) {
                        for waiter in queue {
                            let _ = waiter.reply.send(Err(err.clone()));
                        }
                    }
                    if let Some(queue) = self.pending_sends.remove(&id.0) {
                        for waiter in queue {
                            let _ = waiter.reply.send(Err(err.clone()));
                        }
                    }
                    if let Some(waiters) = self.pending_closes.remove(&id.0) {
                        for tx in waiters {
                            let _ = tx.send(Err(err.clone()));
                        }
                    }
                    self.record_terminal_error(id.0, err);
                }
            }
        }
    }

    fn record_terminal_error(&mut self, id: u32, err: UtpError) {
        while self.terminal_errors.len() >= MAX_TERMINAL_ERRORS {
            if let Some(oldest) = self.terminal_errors_fifo.pop_front() {
                self.terminal_errors.remove(&oldest);
            } else {
                break;
            }
        }
        if !self.terminal_errors.contains_key(&id) {
            self.terminal_errors_fifo.push_back(id);
        }
        self.terminal_errors.insert(id, err);
    }

    fn flush_pending_sends(&mut self, id: UtpConnId, now_us: u64) {
        let Some(mut queue) = self.pending_sends.remove(&id.0) else {
            return;
        };
        while let Some(front) = queue.pop_front() {
            if front.reply.is_closed() {
                continue;
            }
            match self.mux.send(id, &front.data, now_us) {
                Ok(n) => {
                    let _ = front.reply.send(Ok(n));
                }
                Err(UtpError::BufferFull) => {
                    queue.push_front(front);
                    break;
                }
                Err(e) => {
                    let _ = front.reply.send(Err(e));
                }
            }
        }
        if !queue.is_empty() {
            self.pending_sends.insert(id.0, queue);
        }
    }

    fn try_recv_from_mux(&mut self, id: UtpConnId, max_len: usize) -> Result<Vec<u8>, UtpError> {
        let cap = max_len.min(64 * 1024);
        if cap == 0 || !self.readable_conns.contains(&id.0) {
            return Ok(Vec::new());
        }
        if self.recv_scratch.len() < cap {
            self.recv_scratch.resize(cap, 0);
        }
        let Some(buf) = self.recv_scratch.get_mut(..cap) else {
            return Ok(Vec::new());
        };
        match self.mux.recv(id, buf) {
            Ok(n) if n > 0 => {
                if n < cap {
                    self.readable_conns.remove(&id.0);
                }
                Ok(buf.get(..n).map(<[u8]>::to_vec).unwrap_or_default())
            }
            Ok(_) => {
                self.readable_conns.remove(&id.0);
                Ok(Vec::new())
            }
            Err(e) => {
                self.readable_conns.remove(&id.0);
                Err(e)
            }
        }
    }

    fn flush_pending_recvs(&mut self, id: UtpConnId) {
        let Some(mut queue) = self.pending_recvs.remove(&id.0) else {
            return;
        };
        while let Some(front) = queue.pop_front() {
            if front.reply.is_closed() {
                continue;
            }
            if front.max_len == 0 {
                let _ = front.reply.send(Ok(Vec::new()));
                continue;
            }
            match self.try_recv_from_mux(id, front.max_len) {
                Ok(data) if !data.is_empty() => {
                    let _ = front.reply.send(Ok(data));
                }
                Ok(_) => {
                    if self.mux.is_remote_eof(id)
                        || self.mux.conn_state(id) == Some(ConnState::Closed)
                        || self.mux.conn_state(id).is_none()
                    {
                        let _ = front.reply.send(Ok(Vec::new()));
                    } else {
                        queue.push_front(front);
                        break;
                    }
                }
                Err(UtpError::InvalidState) => {
                    let _ = front.reply.send(Ok(Vec::new()));
                }
                Err(e) => {
                    let _ = front.reply.send(Err(e));
                }
            }
        }
        if !queue.is_empty() {
            self.pending_recvs.insert(id.0, queue);
        }
    }

    /// Flushes queued datagrams to `udp`. Returns `false` once the compartment has shut the
    /// socket down.
    async fn drain_outbound(
        mux: &mut StandardUtpMux,
        udp: &dyn TransportDatagram,
        clock: &dyn Clock,
    ) -> bool {
        while let Some(dgram) = mux.poll_outbound() {
            let target = TargetEndpoint::SocketAddr(dgram.to);
            match udp.send_to(&dgram.payload, &target).await {
                Ok(_) => {
                    mux.recycle_outbound_payload(dgram.payload);
                }
                Err(err) => {
                    let now_us = clock.now_us();
                    match classify_udp_send_error(&err) {
                        UdpSendErrorKind::WouldBlockOrEnobufs => {
                            mux.on_outbound_would_block(dgram, now_us);
                            break;
                        }
                        UdpSendErrorKind::MsgTooLong => {
                            let len = dgram.payload.len();
                            let to = dgram.to;
                            mux.recycle_outbound_payload(dgram.payload);
                            mux.on_outbound_emsgsize(to, len, now_us);
                        }
                        UdpSendErrorKind::CompartmentDown => {
                            mux.recycle_outbound_payload(dgram.payload);
                            return false;
                        }
                        UdpSendErrorKind::Transient => {
                            mux.recycle_outbound_payload(dgram.payload);
                        }
                    }
                }
            }
        }
        true
    }

    fn fail_all_waiters(&mut self, err: UtpError) {
        for (_, tx) in self.pending_connects.drain() {
            let _ = tx.send(Err(err.clone()));
        }
        for (_, mut q) in self.pending_sends.drain() {
            while let Some(w) = q.pop_front() {
                let _ = w.reply.send(Err(err.clone()));
            }
        }
        for (_, mut q) in self.pending_recvs.drain() {
            while let Some(w) = q.pop_front() {
                let _ = w.reply.send(Err(err.clone()));
            }
        }
        for (_, waiters) in self.pending_closes.drain() {
            for tx in waiters {
                let _ = tx.send(Err(err.clone()));
            }
        }
    }

    fn prune_abandoned_connects(&mut self) {
        let abandoned: Vec<u32> = self
            .pending_connects
            .iter()
            .filter_map(|(&id, tx)| tx.is_closed().then_some(id))
            .collect();
        for id in abandoned {
            self.pending_connects.remove(&id);
            let _ = self.mux.forget_connection(UtpConnId(id));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{PacketType, UTP_VERSION, UtpHeader, encode_packet_into};
    use bt_sim::BoxFuture;
    use std::net::{IpAddr, Ipv4Addr};

    struct LoopUdpSide {
        local: SocketAddr,
        peer: SocketAddr,
        rx: tokio::sync::Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
        tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    }

    impl TransportDatagram for LoopUdpSide {
        fn local_addr(&self) -> Result<SocketAddr, NetError> {
            Ok(self.local)
        }

        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            target: &'a TargetEndpoint,
        ) -> BoxFuture<'a, Result<usize, NetError>> {
            Box::pin(async move {
                let dst = match target {
                    TargetEndpoint::SocketAddr(s) => *s,
                    TargetEndpoint::HostPort { .. } => {
                        return Err(NetError::InvalidEndpoint("host".to_owned()));
                    }
                };
                assert_eq!(dst, self.peer);
                let _ = self.tx.send((self.local, buf.to_vec())).await;
                Ok(buf.len())
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
            Box::pin(async move {
                let mut rx = self.rx.lock().await;
                let Some((from, data)) = rx.recv().await else {
                    return Err(NetError::ConnectionReset);
                };
                let copy_len = data.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..copy_len), data.get(..copy_len)) {
                    dst.copy_from_slice(src);
                }
                Ok((copy_len, from))
            })
        }
    }

    #[tokio::test]
    async fn cancelled_actor_recv_preserves_bytes_for_subsequent_recv() {
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41002);
        let (a_tx, b_rx) = mpsc::channel(64);
        let (b_tx, a_rx) = mpsc::channel(64);

        let udp_a = Box::new(LoopUdpSide {
            local: addr_a,
            peer: addr_b,
            rx: tokio::sync::Mutex::new(a_rx),
            tx: a_tx,
        });
        let udp_b = Box::new(LoopUdpSide {
            local: addr_b,
            peer: addr_a,
            rx: tokio::sync::Mutex::new(b_rx),
            tx: b_tx,
        });
        let clock = Arc::new(bt_sim::SystemClock::new());
        let cfg = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };

        let (actor_a, join_a) =
            UtpSocketActor::spawn(udp_a, Arc::clone(&clock) as Arc<dyn Clock>, cfg.clone())
                .unwrap_or_else(|e| panic!("spawn a: {e}"));
        let (actor_b, join_b) =
            UtpSocketActor::spawn(udp_b, clock, cfg).unwrap_or_else(|e| panic!("spawn b: {e}"));

        let conn_a = actor_a
            .connect(addr_b)
            .await
            .unwrap_or_else(|e| panic!("connect: {e}"));
        let (conn_b, _) = tokio::time::timeout(std::time::Duration::from_secs(3), actor_b.accept())
            .await
            .unwrap_or_else(|_| panic!("accept timed out"))
            .unwrap_or_else(|| panic!("accept closed"));

        // Enqueue a recv() waiter on side B, poll until queued & pending, then cancel (drop) it.
        {
            let mut cancel_buf = [0_u8; 64];
            let cancelled = actor_b.recv(conn_b, &mut cancel_buf);
            tokio::pin!(cancelled);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(cancelled.as_mut().poll(&mut cx).is_pending());
            tokio::task::yield_now().await;
            assert!(cancelled.as_mut().poll(&mut cx).is_pending());
        }
        tokio::task::yield_now().await;

        // Now send "cancel-safe-payload" from A -> B; cancelled waiter must NOT swallow bytes!
        let payload = b"cancel-safe-payload";
        let n_sent = actor_a
            .send(conn_a, payload)
            .await
            .unwrap_or_else(|e| panic!("send: {e}"));
        assert_eq!(n_sent, payload.len());

        let mut got_buf = [0_u8; 64];
        let got_n = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            actor_b.recv(conn_b, &mut got_buf),
        )
        .await
        .unwrap_or_else(|_| panic!("second recv timed out"))
        .unwrap_or_else(|e| panic!("second recv failed: {e}"));
        assert_eq!(got_buf.get(..got_n), Some(payload.as_slice()));

        // Also ensure rejected inbound accepts when accept queue is full do not crash or leak.
        let mut mux_full = StandardUtpMux::new(UtpConfig::default());
        let syn_hdr = UtpHeader {
            packet_type: PacketType::Syn,
            version: UTP_VERSION,
            extension: 0,
            connection_id: 77,
            timestamp_us: 100,
            timestamp_diff_us: 0,
            wnd_size: 65536,
            seq_nr: 1,
            ack_nr: 0,
        };
        let mut syn_buf = Vec::new();
        let _ = encode_packet_into(&syn_hdr, None, None, 0, &[], &mut syn_buf);
        let evs = mux_full
            .on_udp_packet(addr_a, &syn_buf, 1000)
            .unwrap_or_default();
        if let Some(&UtpPollEvent::IncomingAccepted(rej_id, _)) = evs.first() {
            mux_full.abort_rejected_inbound(rej_id, 1001);
            assert!(mux_full.conn_state(rej_id).is_none());
        }

        let _ = actor_a.shutdown().await;
        let _ = actor_b.shutdown().await;
        let _ = join_a.await;
        let _ = join_b.await;
    }

    /// A [`LoopUdpSide`] that can be shut down the way a kill-switched compartment socket is.
    struct KillableUdp {
        side: LoopUdpSide,
        dead: Arc<std::sync::atomic::AtomicBool>,
        dead_notify: Arc<tokio::sync::Notify>,
    }

    impl KillableUdp {
        fn check_alive(&self) -> Result<(), NetError> {
            if self.dead.load(std::sync::atomic::Ordering::Acquire) {
                return Err(NetError::KillSwitchEngaged {
                    interface: "test0".to_owned(),
                });
            }
            Ok(())
        }
    }

    impl TransportDatagram for KillableUdp {
        fn local_addr(&self) -> Result<SocketAddr, NetError> {
            self.side.local_addr()
        }

        fn send_to<'a>(
            &'a self,
            buf: &'a [u8],
            target: &'a TargetEndpoint,
        ) -> BoxFuture<'a, Result<usize, NetError>> {
            Box::pin(async move {
                self.check_alive()?;
                self.side.send_to(buf, target).await
            })
        }

        fn recv_from<'a>(
            &'a self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
            Box::pin(async move {
                let died = self.dead_notify.notified();
                tokio::pin!(died);
                died.as_mut().enable();
                self.check_alive()?;
                tokio::select! {
                    biased;
                    () = &mut died => Err(NetError::KillSwitchEngaged {
                        interface: "test0".to_owned(),
                    }),
                    res = self.side.recv_from(buf) => res,
                }
            })
        }
    }

    fn loop_pair(a: SocketAddr, b: SocketAddr) -> (LoopUdpSide, LoopUdpSide) {
        let (a_tx, b_rx) = mpsc::channel(64);
        let (b_tx, a_rx) = mpsc::channel(64);
        (
            LoopUdpSide {
                local: a,
                peer: b,
                rx: tokio::sync::Mutex::new(a_rx),
                tx: a_tx,
            },
            LoopUdpSide {
                local: b,
                peer: a,
                rx: tokio::sync::Mutex::new(b_rx),
                tx: b_tx,
            },
        )
    }

    #[tokio::test]
    async fn recoverable_actor_parks_on_socket_loss_and_continues_on_a_replacement() {
        let secs = std::time::Duration::from_secs(3);
        let addr = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let (old_local, old_peer) = (addr(42001), addr(42002));
        let (new_local, new_peer) = (addr(42003), addr(42004));
        let clock: Arc<dyn Clock> = Arc::new(bt_sim::SystemClock::new());
        let cfg = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };

        let (old_side, old_peer_side) = loop_pair(old_local, old_peer);
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dead_notify = Arc::new(tokio::sync::Notify::new());
        let killable = Box::new(KillableUdp {
            side: old_side,
            dead: Arc::clone(&dead),
            dead_notify: Arc::clone(&dead_notify),
        });
        let (actor, join) =
            UtpSocketActor::spawn_recoverable(killable, Arc::clone(&clock), cfg.clone())
                .unwrap_or_else(|e| panic!("spawn recoverable: {e}"));
        let (old_remote, old_remote_join) =
            UtpSocketActor::spawn(Box::new(old_peer_side), Arc::clone(&clock), cfg.clone())
                .unwrap_or_else(|e| panic!("spawn old remote: {e}"));

        let old_conn = tokio::time::timeout(secs, actor.connect(old_peer))
            .await
            .unwrap_or_else(|_| panic!("connect timed out"))
            .unwrap_or_else(|e| panic!("connect: {e}"));
        assert!(actor.is_socket_up());

        // A live socket is never swapped out from under its connections.
        let (spare, _spare_peer) = loop_pair(addr(42005), addr(42006));
        assert!(matches!(
            actor.replace_socket(Box::new(spare)).await,
            Err(NetError::PolicyRejected(_))
        ));

        dead.store(true, std::sync::atomic::Ordering::Release);
        dead_notify.notify_waiters();
        let parked = tokio::time::timeout(secs, actor.socket_lost())
            .await
            .unwrap_or_else(|_| panic!("actor never reported the lost socket"));
        assert!(parked, "a recoverable actor parks instead of exiting");
        assert!(!actor.is_socket_up());
        assert_eq!(
            actor.connect(old_peer).await,
            Err(UtpError::ConnectionReset),
            "no connection may be attempted without a socket"
        );
        assert!(actor.send(old_conn, b"stale").await.is_err());

        let (new_side, new_peer_side) = loop_pair(new_local, new_peer);
        let (new_remote, new_remote_join) =
            UtpSocketActor::spawn(Box::new(new_peer_side), Arc::clone(&clock), cfg)
                .unwrap_or_else(|e| panic!("spawn new remote: {e}"));
        assert_eq!(
            actor.replace_socket(Box::new(new_side)).await,
            Ok(new_local)
        );
        assert!(actor.is_socket_up());
        assert_eq!(actor.local_addr(), new_local);

        let new_conn = tokio::time::timeout(secs, actor.connect(new_peer))
            .await
            .unwrap_or_else(|_| panic!("connect over the replacement timed out"))
            .unwrap_or_else(|e| panic!("connect over the replacement: {e}"));
        assert_ne!(
            new_conn, old_conn,
            "a connection id from before the loss must not alias a new connection"
        );
        assert!(
            actor.send(old_conn, b"stale").await.is_err(),
            "connections from before the loss stay dead on the replacement socket"
        );
        assert_eq!(actor.send(new_conn, b"fresh").await, Ok(5));

        actor.shutdown().await;
        old_remote.shutdown().await;
        new_remote.shutdown().await;
        let _ = join.await;
        let _ = old_remote_join.await;
        let _ = new_remote_join.await;
    }

    #[tokio::test]
    async fn plain_actor_still_exits_when_its_socket_is_lost() {
        let addr = |port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let (side, _peer_side) = loop_pair(addr(42011), addr(42012));
        let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dead_notify = Arc::new(tokio::sync::Notify::new());
        let killable = Box::new(KillableUdp {
            side,
            dead: Arc::clone(&dead),
            dead_notify: Arc::clone(&dead_notify),
        });
        let clock: Arc<dyn Clock> = Arc::new(bt_sim::SystemClock::new());
        let (actor, join) = UtpSocketActor::spawn(killable, clock, UtpConfig::default())
            .unwrap_or_else(|e| panic!("spawn: {e}"));

        dead.store(true, std::sync::atomic::Ordering::Release);
        dead_notify.notify_waiters();
        let lost = tokio::time::timeout(std::time::Duration::from_secs(3), actor.socket_lost())
            .await
            .unwrap_or_else(|_| panic!("actor never noticed the lost socket"));
        assert!(!lost, "a plain actor exits rather than parking");
        let _ = join.await;
        assert!(!actor.is_socket_up());
    }

    #[tokio::test]
    async fn forget_connection_and_actor_forget_emit_zero_fin_or_reset_packets() {
        use crate::packet::{PacketType, UtpPacket};

        struct SpyUdp {
            inner: LoopUdpSide,
            seen_types: Arc<std::sync::Mutex<Vec<PacketType>>>,
        }

        impl TransportDatagram for SpyUdp {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetEndpoint,
            ) -> BoxFuture<'a, Result<usize, NetError>> {
                if let Ok(pkt) = UtpPacket::decode(buf)
                    && let Ok(mut guard) = self.seen_types.lock()
                {
                    guard.push(pkt.header.packet_type);
                }
                self.inner.send_to(buf, target)
            }

            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
                self.inner.recv_from(buf)
            }

            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                self.inner.local_addr()
            }
        }

        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42021);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42022);
        let (side_a, side_b) = loop_pair(addr_a, addr_b);
        let seen_a = Arc::new(std::sync::Mutex::new(Vec::new()));
        let spy_a = Box::new(SpyUdp {
            inner: side_a,
            seen_types: Arc::clone(&seen_a),
        });
        let clock: Arc<dyn Clock> = Arc::new(bt_sim::SystemClock::new());
        let cfg = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };
        let (actor_a, join_a) = UtpSocketActor::spawn(spy_a, Arc::clone(&clock), cfg.clone())
            .unwrap_or_else(|e| panic!("spawn a: {e}"));
        let (actor_b, join_b) = UtpSocketActor::spawn(Box::new(side_b), Arc::clone(&clock), cfg)
            .unwrap_or_else(|e| panic!("spawn b: {e}"));

        let conn_a =
            tokio::time::timeout(std::time::Duration::from_secs(3), actor_a.connect(addr_b))
                .await
                .unwrap_or_else(|_| panic!("connect timeout"))
                .unwrap_or_else(|e| panic!("connect err: {e}"));
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), actor_b.accept())
            .await
            .unwrap_or_else(|_| panic!("accept timeout"));

        assert_eq!(actor_a.send(conn_a, b"hello").await, Ok(5));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        if let Ok(mut guard) = seen_a.lock() {
            guard.clear();
        }

        assert_eq!(actor_a.forget(conn_a).await, Ok(()));
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let post_forget = seen_a
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            !post_forget
                .iter()
                .any(|t| matches!(t, PacketType::Fin | PacketType::Reset)),
            "forget() must emit zero ST_FIN or ST_RESET packets, saw {post_forget:?}"
        );
        assert!(
            actor_a.send(conn_a, b"after-forget").await.is_err(),
            "forgotten connection handle must fail closed"
        );

        // Positive control: `close()` on a new connection emits `ST_FIN`.
        let conn_a2 =
            tokio::time::timeout(std::time::Duration::from_secs(3), actor_a.connect(addr_b))
                .await
                .unwrap_or_else(|_| panic!("connect2 timeout"))
                .unwrap_or_else(|e| panic!("connect2 err: {e}"));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        if let Ok(mut guard) = seen_a.lock() {
            guard.clear();
        }
        assert_eq!(actor_a.close(conn_a2).await, Ok(()));
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let post_close = seen_a
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            post_close.contains(&PacketType::Fin),
            "normal close() must emit ST_FIN, saw {post_close:?}"
        );

        actor_a.shutdown().await;
        actor_b.shutdown().await;
        let _ = join_a.await;
        let _ = join_b.await;
    }

    #[tokio::test]
    async fn dropped_connect_future_forgets_syn_sent_and_stops_retransmits() {
        use crate::packet::{PacketType, UtpPacket};

        struct CountSynUdp {
            inner: LoopUdpSide,
            syn_count: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl TransportDatagram for CountSynUdp {
            fn send_to<'a>(
                &'a self,
                buf: &'a [u8],
                target: &'a TargetEndpoint,
            ) -> BoxFuture<'a, Result<usize, NetError>> {
                if let Ok(pkt) = UtpPacket::decode(buf)
                    && pkt.header.packet_type == PacketType::Syn
                {
                    self.syn_count
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                self.inner.send_to(buf, target)
            }

            fn recv_from<'a>(
                &'a self,
                buf: &'a mut [u8],
            ) -> BoxFuture<'a, Result<(usize, SocketAddr), NetError>> {
                self.inner.recv_from(buf)
            }

            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                self.inner.local_addr()
            }
        }

        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42031);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42032);
        let (side_a, _side_b) = loop_pair(addr_a, addr_b);
        let syn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spy_a = Box::new(CountSynUdp {
            inner: side_a,
            syn_count: Arc::clone(&syn_count),
        });
        let clock: Arc<dyn Clock> = Arc::new(bt_sim::SystemClock::new());
        let (actor_a, join_a) = UtpSocketActor::spawn(spy_a, clock, UtpConfig::default())
            .unwrap_or_else(|e| panic!("spawn a: {e}"));

        // Race a connect future against an immediate timeout so the oneshot receiver drops while
        // the handshake is still in SynSent (no peer actor is listening on `addr_b`).
        let connect_res = tokio::time::timeout(
            std::time::Duration::from_millis(15),
            actor_a.connect(addr_b),
        )
        .await;
        assert!(connect_res.is_err(), "expected connect to time out");

        // Trigger an actor loop tick so `prune_abandoned_connects` runs and forgets the slot.
        let _ = actor_a.forget(UtpConnId(u32::MAX)).await;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let count_after_prune = syn_count.load(std::sync::atomic::Ordering::Relaxed);
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let count_later = syn_count.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            count_later, count_after_prune,
            "dropped connect must forget SynSent entry and stop SYN retransmits"
        );

        actor_a.shutdown().await;
        let _ = join_a.await;
    }

    #[test]
    fn empty_recv_does_not_allocate_scratch_and_drains_when_readable() {
        let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42041);
        let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42042);
        let (side_a, _side_b) = loop_pair(addr_a, addr_b);
        let clock: Arc<dyn Clock> = Arc::new(bt_sim::SystemClock::new());
        let cfg = UtpConfig {
            enforce_per_ip_syn_ratelimit: false,
            ..UtpConfig::default()
        };
        let mut mux_peer = StandardUtpMux::new(cfg.clone());
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let (accept_tx, _accept_rx) = mpsc::channel(16);
        let (socket_tx, _socket_rx) = watch::channel(SocketState {
            local_addr: addr_a,
            up: true,
        });
        let mut actor = UtpSocketActor {
            mux: StandardUtpMux::new(cfg),
            udp: Some(Box::new(side_a)),
            recoverable: false,
            socket_tx,
            clock,
            cmd_rx,
            accept_tx,
            pending_connects: HashMap::new(),
            pending_sends: HashMap::new(),
            pending_recvs: HashMap::new(),
            pending_closes: HashMap::new(),
            terminal_errors: HashMap::new(),
            terminal_errors_fifo: VecDeque::new(),
            readable_conns: HashSet::new(),
            recv_scratch: Vec::new(),
        };

        // Complete handshake between `actor.mux` (initiator) and `mux_peer` (responder).
        let id_a = actor
            .mux
            .connect(addr_b, 1_000)
            .unwrap_or_else(|e| panic!("connect: {e:?}"));
        let syn = actor
            .mux
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_SYN"));
        let ev_b = mux_peer
            .on_udp_packet(addr_a, &syn.payload, 2_000)
            .unwrap_or_default();
        let id_b = ev_b
            .iter()
            .find_map(|e| match e {
                UtpPollEvent::IncomingAccepted(id, _) => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected IncomingAccepted"));
        let synack = mux_peer
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected SYN-ACK"));
        let _ = actor.mux.on_udp_packet(addr_b, &synack.payload, 3_000);

        // Empty recv with 64 KiB max_len MUST NOT allocate `recv_scratch`.
        let (tx1, mut rx1) = oneshot::channel();
        actor.handle_command(ActorCmd::Recv {
            id: id_a,
            max_len: 64 * 1024,
            reply: tx1,
        });
        assert_eq!(
            actor.recv_scratch.capacity(),
            0,
            "empty recv must not allocate 64 KiB scratch buffer"
        );
        assert!(rx1.try_recv().is_err());

        // Deliver a small payload from `mux_peer` -> `actor.mux`: scratch allocates once and returns exact slice.
        let _ = mux_peer.send(id_b, b"hello-m24", 4_000);
        let data_pkt = mux_peer
            .poll_outbound()
            .unwrap_or_else(|| panic!("expected ST_DATA"));
        let evs = actor
            .mux
            .on_udp_packet(addr_b, &data_pkt.payload, 5_000)
            .unwrap_or_default();
        actor.dispatch_events(evs);
        assert_eq!(rx1.try_recv(), Ok(Ok(b"hello-m24".to_vec())));
        let cap_after_first = actor.recv_scratch.capacity();
        assert!(cap_after_first >= 64 * 1024);

        // Subsequent empty recv does not reallocate or grow `recv_scratch`.
        let (tx2, _rx2) = oneshot::channel();
        actor.handle_command(ActorCmd::Recv {
            id: id_a,
            max_len: 64 * 1024,
            reply: tx2,
        });
        assert_eq!(actor.recv_scratch.capacity(), cap_after_first);
    }
}
