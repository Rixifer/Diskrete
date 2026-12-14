//! BEP 55 `ut_holepunch` coordinator with strict Clearnet-only, `private=1`,
//! and non-bogon / non-local IP guards.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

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

const RENDEZVOUS_WINDOW_MS: u64 = 10_000;
const RENDEZVOUS_MAX_PER_WINDOW: usize = 5;
const GLOBAL_DIAL_WINDOW_MS: u64 = 10_000;
const MAX_GLOBAL_DIALS_PER_WINDOW: usize = 16;

/// Policy and state manager for BEP 55 holepunching.
#[derive(Clone, Debug)]
pub struct HolepunchManager {
    enabled: bool,
    stealth_mode: bool,
    max_recent_targets: usize,
    recent_dials: HashMap<IpAddr, u64>,
    recent_fifo: VecDeque<IpAddr>,
    cooldown_ms: u64,
    global_dial_times: VecDeque<u64>,
    rendezvous_rates: HashMap<u64, VecDeque<u64>>,
    rendezvous_peers_fifo: VecDeque<u64>,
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
            global_dial_times: VecDeque::new(),
            rendezvous_rates: HashMap::new(),
            rendezvous_peers_fifo: VecDeque::new(),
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
        mut msg: HolepunchMsg,
        lookup_peer_by_addr: impl Fn(SocketAddr) -> Option<(u64, bool)>,
        now_ms: u64,
    ) -> Vec<HolepunchAction> {
        let (from_peer_key, from_addr) = from;
        if !self.is_allowed(policy, is_private) {
            return Vec::new();
        }
        msg.addr = msg.addr.to_canonical();
        if msg.validate_target(false).is_err() {
            return Vec::new();
        }
        let canon_target_ip = msg.addr;
        let target = SocketAddr::new(canon_target_ip, msg.port);
        let canon_from = SocketAddr::new(from_addr.ip().to_canonical(), from_addr.port());

        match msg.msg_type {
            HolepunchMsgType::Error => Vec::new(),
            HolepunchMsgType::Connect => {
                if !is_valid_public_peer_addr(target) {
                    return Vec::new();
                }
                if let Some(&last_ms) = self.recent_dials.get(&canon_target_ip)
                    && now_ms.saturating_sub(last_ms) < self.cooldown_ms
                {
                    return Vec::new();
                }
                while let Some(&ts) = self.global_dial_times.front() {
                    if now_ms.saturating_sub(ts) >= GLOBAL_DIAL_WINDOW_MS {
                        self.global_dial_times.pop_front();
                    } else {
                        break;
                    }
                }
                if self.global_dial_times.len() >= MAX_GLOBAL_DIALS_PER_WINDOW {
                    return Vec::new();
                }
                self.record_dial(canon_target_ip, now_ms);
                self.global_dial_times.push_back(now_ms);
                vec![HolepunchAction::DialUtp { target }]
            }
            HolepunchMsgType::Rendezvous => {
                if !self.admit_rendezvous(from_peer_key, now_ms) {
                    return Vec::new();
                }
                if !is_valid_public_peer_addr(target) || !is_valid_public_peer_addr(canon_from) {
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
                if target == canon_from {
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
                            addr: canon_from.ip(),
                            port: canon_from.port(),
                            error_code: 0,
                        },
                    },
                ]
            }
        }
    }

    fn admit_rendezvous(&mut self, peer_key: u64, now_ms: u64) -> bool {
        if !self.rendezvous_rates.contains_key(&peer_key) {
            while self.rendezvous_rates.len() >= self.max_recent_targets {
                let Some(evict) = self.rendezvous_peers_fifo.pop_front() else {
                    break;
                };
                self.rendezvous_rates.remove(&evict);
            }
            self.rendezvous_peers_fifo.push_back(peer_key);
        }
        let window = self.rendezvous_rates.entry(peer_key).or_default();
        while let Some(&ts) = window.front() {
            if now_ms.saturating_sub(ts) >= RENDEZVOUS_WINDOW_MS {
                window.pop_front();
            } else {
                break;
            }
        }
        if window.len() >= RENDEZVOUS_MAX_PER_WINDOW {
            return false;
        }
        window.push_back(now_ms);
        true
    }

    fn record_dial(&mut self, target_ip: IpAddr, now_ms: u64) {
        if !self.recent_dials.contains_key(&target_ip) {
            while self.recent_dials.len() >= self.max_recent_targets {
                let Some(evict) = self.recent_fifo.pop_front() else {
                    break;
                };
                self.recent_dials.remove(&evict);
            }
            self.recent_fifo.push_back(target_ip);
        }
        self.recent_dials.insert(target_ip, now_ms);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use bt_net::{CompartmentPolicy, DnsPolicy};
    use bt_wire::{HolepunchMsg, HolepunchMsgType};

    use super::{HolepunchAction, HolepunchManager, error_code};

    fn clearnet_policy() -> CompartmentPolicy {
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        }
    }

    #[test]
    fn connect_port_rotation_same_ip_is_throttled() {
        let mut mgr = HolepunchManager::new(true, false);
        let policy = clearnet_policy();
        let from = (
            1_u64,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1)), 5000),
        );
        let ip = IpAddr::V4(Ipv4Addr::new(151, 101, 1, 10));

        let first = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: ip,
                port: 4001,
                error_code: 0,
            },
            |_| None,
            1_000,
        );
        assert_eq!(
            first,
            vec![HolepunchAction::DialUtp {
                target: SocketAddr::new(ip, 4001)
            }]
        );

        let rotated = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: ip,
                port: 4002,
                error_code: 0,
            },
            |_| None,
            2_000,
        );
        assert!(rotated.is_empty());

        let mapped_v6 = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: IpAddr::V6(Ipv4Addr::new(151, 101, 1, 10).to_ipv6_mapped()),
                port: 4003,
                error_code: 0,
            },
            |_| None,
            5_000,
        );
        assert!(mapped_v6.is_empty());

        let after_cooldown = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: ip,
                port: 4004,
                error_code: 0,
            },
            |_| None,
            11_000,
        );
        assert_eq!(after_cooldown.len(), 1);
    }

    #[test]
    fn connect_enforces_global_dial_budget() {
        let mut mgr = HolepunchManager::new(true, false);
        let policy = clearnet_policy();
        let from = (
            1_u64,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1)), 5000),
        );

        for i in 0_u8..16_u8 {
            let actions = mgr.on_message(
                &policy,
                false,
                from,
                HolepunchMsg {
                    msg_type: HolepunchMsgType::Connect,
                    addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, i.saturating_add(1))),
                    port: 5000,
                    error_code: 0,
                },
                |_| None,
                1_000,
            );
            assert_eq!(actions.len(), 1);
        }

        let throttled = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, 99)),
                port: 5000,
                error_code: 0,
            },
            |_| None,
            5_000,
        );
        assert!(throttled.is_empty());

        let recovered = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Connect,
                addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, 100)),
                port: 5000,
                error_code: 0,
            },
            |_| None,
            11_000,
        );
        assert_eq!(recovered.len(), 1);
    }

    #[test]
    fn rendezvous_rate_limits_per_peer_and_rejects_mapped_ipv6_self() {
        let mut mgr = HolepunchManager::new(true, false);
        let policy = clearnet_policy();
        let from_ip = Ipv4Addr::new(93, 184, 216, 10);
        let from = (7_u64, SocketAddr::new(IpAddr::V4(from_ip), 51413));
        let mapped_self = IpAddr::V6(Ipv6Addr::from(from_ip.to_ipv6_mapped().segments()));

        let self_actions = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Rendezvous,
                addr: mapped_self,
                port: 51413,
                error_code: 0,
            },
            |_| Some((7, true)),
            1_000,
        );
        assert_eq!(self_actions.len(), 1);
        assert!(matches!(
            self_actions.first(),
            Some(HolepunchAction::SendToPeer {
                peer_key: 7,
                msg: HolepunchMsg {
                    msg_type: HolepunchMsgType::Error,
                    error_code: error_code::NO_SELF,
                    ..
                }
            })
        ));

        let mapped_from = (8_u64, SocketAddr::new(mapped_self, 51413));
        let reverse_self = mgr.on_message(
            &policy,
            false,
            mapped_from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Rendezvous,
                addr: IpAddr::V4(from_ip),
                port: 51413,
                error_code: 0,
            },
            |_| Some((8, true)),
            1_050,
        );
        assert!(matches!(
            reverse_self.first(),
            Some(HolepunchAction::SendToPeer {
                peer_key: 8,
                msg: HolepunchMsg {
                    msg_type: HolepunchMsgType::Error,
                    error_code: error_code::NO_SELF,
                    ..
                }
            })
        ));

        for step in 0..4 {
            let actions = mgr.on_message(
                &policy,
                false,
                from,
                HolepunchMsg {
                    msg_type: HolepunchMsgType::Rendezvous,
                    addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, 55)),
                    port: 51414,
                    error_code: 0,
                },
                |_| None,
                1_100 + step * 100,
            );
            assert_eq!(actions.len(), 1);
        }

        // 6th Rendezvous within 10s is dropped silently (no Error reflection amplification).
        let dropped = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Rendezvous,
                addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, 55)),
                port: 51414,
                error_code: 0,
            },
            |_| None,
            2_000,
        );
        assert!(dropped.is_empty());

        // Window expires after 10s.
        let allowed_again = mgr.on_message(
            &policy,
            false,
            from,
            HolepunchMsg {
                msg_type: HolepunchMsgType::Rendezvous,
                addr: IpAddr::V4(Ipv4Addr::new(151, 101, 1, 55)),
                port: 51414,
                error_code: 0,
            },
            |_| None,
            11_000,
        );
        assert_eq!(allowed_again.len(), 1);
    }
}
