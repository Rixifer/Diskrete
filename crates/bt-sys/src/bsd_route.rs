//! Pure-Rust bounds-checked parser for BSD/Darwin `PF_ROUTE` `rt_msghdr` messages.

use crate::InterfaceIndex;

/// Darwin `RTM_VERSION` constant from `<net/route.h>`.
pub const DARWIN_RTM_VERSION: u8 = 5;

/// Darwin `rtm_type` message opcodes from `<net/route.h>`.
pub const DARWIN_RTM_ADD: u8 = 0x1;
pub const DARWIN_RTM_DELETE: u8 = 0x2;
pub const DARWIN_RTM_CHANGE: u8 = 0x3;
pub const DARWIN_RTM_REDIRECT: u8 = 0x6;

/// Darwin `rtm_flags` bit marking host-specific routes (`/32` or `/128`).
pub const DARWIN_RTF_HOST: i32 = 0x4;

/// Darwin `rtm_addrs` bitmask slots from `<net/route.h>`.
pub const DARWIN_RTA_DST: i32 = 0x1;
pub const DARWIN_RTA_NETMASK: i32 = 0x4;

/// Byte length of Darwin `struct rt_msghdr` (verified against `libc::rt_msghdr` on macOS).
pub const RT_MSGHDR_SIZE: usize = 92;

/// Parsed Darwin `PF_ROUTE` route change message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BsdRouteMsg {
    pub rtm_type: u8,
    pub index: Option<InterfaceIndex>,
    pub is_default_route: bool,
}

/// Errors produced when parsing Darwin `PF_ROUTE` frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BsdRouteParseError {
    TruncatedHeader,
    InvalidMessageLength(u16),
    UnsupportedVersion(u8),
}

fn is_zero_sockaddr_prefix(sa_slice: &[u8]) -> bool {
    let Some(&sa_len) = sa_slice.first() else {
        // Compressed all-zero `sa_len == 0` BSD netmask/destination encodes `0.0.0.0/0` or `::/0`.
        return true;
    };
    if sa_len == 0 {
        return true;
    }
    let inspect_end = usize::from(sa_len).min(sa_slice.len()).min(24);
    if inspect_end <= 2 {
        return true;
    }
    let Some(prefix_bytes) = sa_slice.get(2..inspect_end) else {
        return false;
    };
    prefix_bytes.iter().all(|&b| b == 0)
}

fn is_default_or_half_space_netmask(sa_slice: &[u8]) -> bool {
    if is_zero_sockaddr_prefix(sa_slice) {
        return true;
    }
    let inspect_end = usize::from(sa_slice.first().copied().unwrap_or(0))
        .min(sa_slice.len())
        .min(24);
    let sa_family = sa_slice.get(1).copied().unwrap_or(0);
    // Match IPv4 /1 split-tunnel override masks (`0.0.0.0/1` or `128.0.0.0/1` netmask = `128.0.0.0`).
    if (sa_family == 0 || sa_family == 2)
        && inspect_end >= 5
        && sa_slice.get(2..4) == Some(&[0, 0][..])
        && sa_slice.get(4) == Some(&0x80)
    {
        return sa_slice
            .get(5..inspect_end.min(8))
            .is_some_and(|rest| rest.iter().all(|&b| b == 0));
    }
    // Match IPv6 /1 split-tunnel override masks (`::/1` or `8000::/1` netmask = `8000::`).
    if (sa_family == 0 || sa_family == 30)
        && inspect_end >= 9
        && sa_slice.get(2..8) == Some(&[0, 0, 0, 0, 0, 0][..])
        && sa_slice.get(8) == Some(&0x80)
    {
        return sa_slice
            .get(9..inspect_end)
            .is_some_and(|rest| rest.iter().all(|&b| b == 0));
    }
    false
}

fn roundup_sa_len(sa_len: u8) -> usize {
    if sa_len == 0 {
        4
    } else {
        let len = usize::from(sa_len);
        (len.saturating_add(3)) & !3
    }
}

/// Parses a slice of concatenated BSD/Darwin `PF_ROUTE` messages without unsafe pointer reads.
pub fn parse_bsd_route_messages(buf: &[u8]) -> Result<Vec<BsdRouteMsg>, BsdRouteParseError> {
    let mut out = Vec::new();
    let mut offset = 0_usize;

    while offset < buf.len() {
        let Some(rem) = buf.get(offset..) else {
            break;
        };
        let Some(len_bytes) = rem.get(0..2) else {
            return Err(BsdRouteParseError::TruncatedHeader);
        };
        let Ok(len_arr) = <[u8; 2]>::try_from(len_bytes) else {
            return Err(BsdRouteParseError::TruncatedHeader);
        };
        let msglen_u16 = u16::from_ne_bytes(len_arr);
        let msglen = usize::from(msglen_u16);
        if msglen < 4 || msglen > rem.len() {
            return Err(BsdRouteParseError::InvalidMessageLength(msglen_u16));
        }

        let Some(frame) = rem.get(..msglen) else {
            return Err(BsdRouteParseError::InvalidMessageLength(msglen_u16));
        };
        let version = frame.get(2).copied().unwrap_or(0);
        if version != DARWIN_RTM_VERSION {
            return Err(BsdRouteParseError::UnsupportedVersion(version));
        }

        let rtm_type = frame.get(3).copied().unwrap_or(0);
        if matches!(
            rtm_type,
            DARWIN_RTM_ADD | DARWIN_RTM_DELETE | DARWIN_RTM_CHANGE | DARWIN_RTM_REDIRECT
        ) {
            if frame.len() < RT_MSGHDR_SIZE {
                return Err(BsdRouteParseError::TruncatedHeader);
            }
            let Some(idx_bytes) = frame.get(4..6) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let Ok(idx_arr) = <[u8; 2]>::try_from(idx_bytes) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let rtm_index = u16::from_ne_bytes(idx_arr);

            let Some(flags_bytes) = frame.get(8..12) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let Ok(flags_arr) = <[u8; 4]>::try_from(flags_bytes) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let rtm_flags = i32::from_ne_bytes(flags_arr);

            let Some(addrs_bytes) = frame.get(12..16) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let Ok(addrs_arr) = <[u8; 4]>::try_from(addrs_bytes) else {
                return Err(BsdRouteParseError::TruncatedHeader);
            };
            let rtm_addrs = i32::from_ne_bytes(addrs_arr);

            let trailing = frame.get(RT_MSGHDR_SIZE..).unwrap_or(&[]);
            let mut attr_offset = 0_usize;
            let mut dst_slice: Option<&[u8]> = None;
            let mut netmask_slice: Option<&[u8]> = None;
            let mut truncated_attrs = false;

            for bit_idx in 0..8_u32 {
                let bit = 1_i32 << bit_idx;
                if (rtm_addrs & bit) == 0 {
                    continue;
                }
                let Some(attr_rem) = trailing.get(attr_offset..) else {
                    truncated_attrs = true;
                    break;
                };
                let Some(&sa_len) = attr_rem.first() else {
                    truncated_attrs = true;
                    break;
                };
                let step = roundup_sa_len(sa_len);
                if step > attr_rem.len() && usize::from(sa_len) > attr_rem.len() {
                    truncated_attrs = true;
                    break;
                }
                let sa_slice = if sa_len == 0 {
                    &[][..]
                } else {
                    match attr_rem.get(..usize::from(sa_len)) {
                        Some(s) => s,
                        None => {
                            truncated_attrs = true;
                            break;
                        }
                    }
                };
                if bit == DARWIN_RTA_DST {
                    dst_slice = Some(sa_slice);
                } else if bit == DARWIN_RTA_NETMASK {
                    netmask_slice = Some(sa_slice);
                }
                attr_offset = attr_offset.saturating_add(step);
            }

            let is_default_route = if (rtm_flags & DARWIN_RTF_HOST) != 0 {
                false
            } else if let Some(mask) = netmask_slice {
                is_default_or_half_space_netmask(mask)
            } else if let Some(dst) = dst_slice {
                is_zero_sockaddr_prefix(dst)
            } else {
                truncated_attrs && (rtm_addrs & (DARWIN_RTA_DST | DARWIN_RTA_NETMASK)) != 0
            };

            out.push(BsdRouteMsg {
                rtm_type,
                index: InterfaceIndex::new(u32::from(rtm_index)),
                is_default_route,
            });
        }

        offset = offset.saturating_add(msglen);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rtm_header(
        buf: &mut Vec<u8>,
        msglen: usize,
        rtm_type: u8,
        rtm_index: u16,
        rtm_flags: i32,
        rtm_addrs: i32,
    ) {
        let len_u16 = u16::try_from(msglen).unwrap_or(0);
        let mut hdr = [0_u8; RT_MSGHDR_SIZE];
        if let Some(slot) = hdr.get_mut(0..2) {
            slot.copy_from_slice(&len_u16.to_ne_bytes());
        }
        if let Some(slot) = hdr.get_mut(2) {
            *slot = DARWIN_RTM_VERSION;
        }
        if let Some(slot) = hdr.get_mut(3) {
            *slot = rtm_type;
        }
        if let Some(slot) = hdr.get_mut(4..6) {
            slot.copy_from_slice(&rtm_index.to_ne_bytes());
        }
        if let Some(slot) = hdr.get_mut(8..12) {
            slot.copy_from_slice(&rtm_flags.to_ne_bytes());
        }
        if let Some(slot) = hdr.get_mut(12..16) {
            slot.copy_from_slice(&rtm_addrs.to_ne_bytes());
        }
        buf.extend_from_slice(&hdr);
    }

    #[test]
    fn miri_bsd_route_parses_default_and_scoped_routes() {
        let mut raw = Vec::new();

        // 1. IPv4 default route (RTA_DST = 0.0.0.0, RTA_NETMASK = compressed sa_len 0) on utun index 11
        let mut attrs1 = Vec::new();
        // RTA_DST: sockaddr_in (16 bytes, all zero addr)
        attrs1.extend_from_slice(&[16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // RTA_NETMASK: compressed 4-byte zero slot (sa_len = 0)
        attrs1.extend_from_slice(&[0, 0, 0, 0]);
        push_rtm_header(
            &mut raw,
            RT_MSGHDR_SIZE.saturating_add(attrs1.len()),
            DARWIN_RTM_ADD,
            11,
            0,
            DARWIN_RTA_DST | DARWIN_RTA_NETMASK,
        );
        raw.extend_from_slice(&attrs1);

        // 2. Non-default /24 route on en0 index 6 (RTA_NETMASK = 255.255.255.0)
        let mut attrs2 = Vec::new();
        attrs2.extend_from_slice(&[16, 2, 0, 0, 192, 168, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        attrs2.extend_from_slice(&[7, 2, 0, 0, 255, 255, 255, 0]);
        push_rtm_header(
            &mut raw,
            RT_MSGHDR_SIZE.saturating_add(attrs2.len()),
            DARWIN_RTM_DELETE,
            6,
            0,
            DARWIN_RTA_DST | DARWIN_RTA_NETMASK,
        );
        raw.extend_from_slice(&attrs2);

        // 3. Non-route RTM_IFINFO frame (short 32-byte frame) is skipped cleanly
        let mut ifinfo = [0_u8; 32];
        if let Some(slot) = ifinfo.get_mut(0..2) {
            slot.copy_from_slice(&32_u16.to_ne_bytes());
        }
        if let Some(slot) = ifinfo.get_mut(2) {
            *slot = DARWIN_RTM_VERSION;
        }
        if let Some(slot) = ifinfo.get_mut(3) {
            *slot = 0x0e;
        }
        raw.extend_from_slice(&ifinfo);

        // 4. Host route with RTF_HOST set and no netmask -> never treated as default route
        push_rtm_header(
            &mut raw,
            RT_MSGHDR_SIZE,
            DARWIN_RTM_CHANGE,
            11,
            DARWIN_RTF_HOST,
            0,
        );

        let parsed = parse_bsd_route_messages(&raw);
        assert_eq!(
            parsed,
            Ok(vec![
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_ADD,
                    index: Some(InterfaceIndex(11)),
                    is_default_route: true,
                },
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_DELETE,
                    index: Some(InterfaceIndex(6)),
                    is_default_route: false,
                },
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_CHANGE,
                    index: Some(InterfaceIndex(11)),
                    is_default_route: false,
                },
            ])
        );
    }

    #[test]
    fn miri_bsd_route_rejects_malformed_frames() {
        assert_eq!(
            parse_bsd_route_messages(&[1]),
            Err(BsdRouteParseError::TruncatedHeader)
        );
        assert_eq!(
            parse_bsd_route_messages(&[0, 0, DARWIN_RTM_VERSION, DARWIN_RTM_ADD]),
            Err(BsdRouteParseError::InvalidMessageLength(0))
        );
        assert_eq!(
            parse_bsd_route_messages(&[8, 0, 99, DARWIN_RTM_ADD, 0, 0, 0, 0]),
            Err(BsdRouteParseError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn miri_bsd_route_detects_slash_one_split_tunnel_overrides_and_rejects_slash_eight() {
        let mut raw = Vec::new();

        // 1. IPv4 `/1` netmask (`128.0.0.0`, family=2) -> default-override route
        let v4_slash1 = [5_u8, 2, 0, 0, 0x80, 0, 0, 0];
        let total1 = RT_MSGHDR_SIZE.saturating_add(v4_slash1.len());
        push_rtm_header(&mut raw, total1, DARWIN_RTM_ADD, 7, 0, DARWIN_RTA_NETMASK);
        raw.extend_from_slice(&v4_slash1);

        // 2. IPv6 `/1` netmask (`8000::`, family=30) -> default-override route
        let v6_slash1 = [9_u8, 30, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0];
        let total2 = RT_MSGHDR_SIZE.saturating_add(v6_slash1.len());
        push_rtm_header(&mut raw, total2, DARWIN_RTM_ADD, 8, 0, DARWIN_RTA_NETMASK);
        raw.extend_from_slice(&v6_slash1);

        // 3. IPv4 `/8` netmask (`255.0.0.0`) -> scoped route only
        let v4_slash8 = [5_u8, 2, 0, 0, 0xff, 0, 0, 0];
        let total3 = RT_MSGHDR_SIZE.saturating_add(v4_slash8.len());
        push_rtm_header(&mut raw, total3, DARWIN_RTM_ADD, 9, 0, DARWIN_RTA_NETMASK);
        raw.extend_from_slice(&v4_slash8);

        let parsed = parse_bsd_route_messages(&raw);
        assert_eq!(
            parsed,
            Ok(vec![
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_ADD,
                    index: Some(InterfaceIndex(7)),
                    is_default_route: true,
                },
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_ADD,
                    index: Some(InterfaceIndex(8)),
                    is_default_route: true,
                },
                BsdRouteMsg {
                    rtm_type: DARWIN_RTM_ADD,
                    index: Some(InterfaceIndex(9)),
                    is_default_route: false,
                },
            ])
        );
    }
}
