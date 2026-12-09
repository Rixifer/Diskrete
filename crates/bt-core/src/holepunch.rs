//! BEP 55 `ut_holepunch` coordinator with strict Clearnet-only, `private=1`,
//! and non-bogon / non-local IP guards.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use bt_net::CompartmentPolicy;
use bt_wire::{HolepunchMsg, HolepunchMsgType, is_valid_public_peer_addr};

/// BEP 55 standard error codes.
pub mod error_code {
    pub const NO_SUCH_PEER: u32 = 1;
    pub const NOT_CONNECTED: u32 = 2;
    pub const NO_SUPPORT: u32 = 3;
    pub const NO_SELF: u32 = 4;
}

/// Action emitted by [`HolepunchManager`] for swarm execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HolepunchAction {
    /// Send a `ut_holepunch` message to connected peer `peer_key`.
    SendToPeer { peer_key: u64, msg: HolepunchMsg },
    /// Initiate a uTP rendezvous connect toward `target`.
    DialUtp { target: SocketAddr },
}

/// Policy and state manager for BEP 55 holepunching.
#[derive(Clone, Debug)]
pub struct HolepunchManager {
    enabled: bool,
    stealth_mode: bool,
    max_recent_targets: usize,
    recent_dials: HashMap<SocketAddr, u64>,
    recent_fifo: VecDeque<SocketAddr>,
    cooldown_ms: u64,
}

impl Default for HolepunchManager {
    fn default() -> Self {
        Self::new(true, false)
    }
}

impl HolepunchManager {
    /// Creates a new `HolepunchManager`.
    #[must_use]
    pub fn new(enabled: bool, stealth_mode: bool) -> Self {
        Self {
            enabled,
            stealth_mode,
            max_recent_targets: 256,
            recent_dials: HashMap::new(),
            recent_fifo: VecDeque::new(),
            cooldown_ms: 10_000,
        }
    }

    /// Returns `true` ONLY under Clearnet policy when enabled, non-private, and non-stealth.
    #[must_use]
    pub const fn is_allowed(&self, policy: &CompartmentPolicy, is_private: bool) -> bool {
        self.enabled
            && !self.stealth_mode
            && !is_private
            && matches!(policy, CompartmentPolicy::Clearnet { .. })
    }

    /// Processes an incoming BEP 55 `ut_holepunch` message from `from` (`peer_key`, `addr`),
    /// enforcing Clearnet-only policy, `!is_private`, and strict non-bogon/non-local target checks.
    pub fn on_message(
        &mut self,
        policy: &CompartmentPolicy,
        is_private: bool,
        from: (u64, SocketAddr),
        msg: HolepunchMsg,
        lookup_peer_by_addr: impl Fn(SocketAddr) -> Option<(u64, bool)>,
        now_ms: u64,
    ) -> Vec<HolepunchAction> {
        let (from_peer_key, from_addr) = from;
        if !self.is_allowed(policy, is_private) {
            return Vec::new();
        }
        if msg.validate_target(false).is_err() {
            return Vec::new();
        }
        let target = SocketAddr::new(msg.addr, msg.port);

        match msg.msg_type {
            HolepunchMsgType::Error => Vec::new(),
            HolepunchMsgType::Connect => {
                if !is_valid_public_peer_addr(target) {
                    return Vec::new();
                }
                if let Some(&last_ms) = self.recent_dials.get(&target)
                    && now_ms.saturating_sub(last_ms) < self.cooldown_ms
                {
                    return Vec::new();
                }
                self.record_dial(target, now_ms);
                vec![HolepunchAction::DialUtp { target }]
            }
            HolepunchMsgType::Rendezvous => {
                if !is_valid_public_peer_addr(target) || !is_valid_public_peer_addr(from_addr) {
                    return vec![HolepunchAction::SendToPeer {
                        peer_key: from_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Error,
                            addr: msg.addr,
                            port: msg.port,
                            error_code: error_code::NO_SUCH_PEER,
                        },
                    }];
                }
                if target == from_addr {
                    return vec![HolepunchAction::SendToPeer {
                        peer_key: from_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Error,
                            addr: msg.addr,
                            port: msg.port,
                            error_code: error_code::NO_SELF,
                        },
                    }];
                }
                let Some((target_peer_key, target_supports_hp)) = lookup_peer_by_addr(target)
                else {
                    return vec![HolepunchAction::SendToPeer {
                        peer_key: from_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Error,
                            addr: msg.addr,
                            port: msg.port,
                            error_code: error_code::NOT_CONNECTED,
                        },
                    }];
                };
                if !target_supports_hp {
                    return vec![HolepunchAction::SendToPeer {
                        peer_key: from_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Error,
                            addr: msg.addr,
                            port: msg.port,
                            error_code: error_code::NO_SUPPORT,
                        },
                    }];
                }

                // Relay Connect to both initiator and target!
                vec![
                    HolepunchAction::SendToPeer {
                        peer_key: from_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Connect,
                            addr: target.ip(),
                            port: target.port(),
                            error_code: 0,
                        },
                    },
                    HolepunchAction::SendToPeer {
                        peer_key: target_peer_key,
                        msg: HolepunchMsg {
                            msg_type: HolepunchMsgType::Connect,
                            addr: from_addr.ip(),
                            port: from_addr.port(),
                            error_code: 0,
                        },
                    },
                ]
            }
        }
    }

    fn record_dial(&mut self, target: SocketAddr, now_ms: u64) {
        if !self.recent_dials.contains_key(&target) {
            while self.recent_dials.len() >= self.max_recent_targets {
                let Some(evict) = self.recent_fifo.pop_front() else {
                    break;
                };
                self.recent_dials.remove(&evict);
            }
            self.recent_fifo.push_back(target);
        }
        self.recent_dials.insert(target, now_ms);
    }
}
