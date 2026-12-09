//! Pure-Rust Linux `NETLINK_ROUTE` framing & checked alignment parser.
//!
//! Kept platform-independent so `cargo +nightly miri test -p bt-sys` verifies
//! every layout invariant, alignment calculation, and unaligned header reader on
//! both Windows and Linux hosts without requiring kernel Netlink syscalls.

use core::mem::size_of;
use core::ptr::NonNull;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Netlink message types used by `NETLINK_ROUTE` enumeration and watchers.
pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELLINK_OR_UNUSED: u16 = 17;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;

/// Netlink message flags (`NLM_F_*`).
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

/// Netlink route attribute IDs (`IFLA_*` / `IFA_*` / `RTA_*`).
pub const IFLA_IFNAME: u16 = 3;
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const RTA_OIF: u16 = 4;

/// Linux address family constants (`AF_INET` = 2, `AF_INET6` = 10).
pub const LINUX_AF_INET: u8 = 2;
pub const LINUX_AF_INET6: u8 = 10;

/// Netlink alignment granularity (`NLMSG_ALIGNTO` / `RTA_ALIGNTO` = 4).
pub const NL_ALIGN: usize = 4;

/// C ABI layout matching Linux `struct nlmsghdr` (16 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

/// C ABI layout matching Linux `struct ifinfomsg` (16 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

/// C ABI layout matching Linux `struct ifaddrmsg` (8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

/// C ABI layout matching Linux `struct rtattr` (4 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtAttrHdr {
    pub rta_len: u16,
    pub rta_type: u16,
}

/// C ABI layout matching Linux `struct rtmsg` (12 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

/// Parsed `NETLINK_ROUTE` message variants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedNetlinkMsg {
    Noop,
    Done,
    Error(i32),
    Link {
        is_del: bool,
        index: u32,
        flags: u32,
        name: Option<String>,
    },
    Addr {
        is_del: bool,
        index: u32,
        family: u8,
        addr: Option<IpAddr>,
    },
    Route {
        is_del: bool,
        family: u8,
        dst_len: u8,
        oif: Option<u32>,
    },
    Other {
        nlmsg_type: u16,
    },
}

/// Errors produced when parsing untrusted/truncated Netlink payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetlinkParseError {
    TruncatedHeader,
    InvalidMessageLength(u32),
    TruncatedPayload,
    InvalidAttrLength(u16),
    AlignmentOverflow,
}

/// Aligns `len` up to a 4-byte Netlink boundary without overflow.
#[must_use]
pub const fn nl_align_4(len: usize) -> Option<usize> {
    let Some(added) = len.checked_add(NL_ALIGN - 1) else {
        return None;
    };
    Some(added & !(NL_ALIGN - 1))
}

/// Safely reads an unaligned `Copy` POD header `T` from raw pointer `ptr` if
/// `avail >= size_of::<T>()`.
///
/// # Safety
/// Caller guarantees `ptr` points to at least `avail` readable initialized bytes
/// for the duration of this call.
pub unsafe fn read_unaligned_checked<T: Copy>(ptr: NonNull<u8>, avail: usize) -> Option<T> {
    if avail < size_of::<T>() {
        return None;
    }
    // SAFETY: Caller guarantees `avail >= size_of::<T>()` readable initialized bytes at `ptr`,
    // and `read_unaligned` handles arbitrary byte alignment cleanly.
    Some(unsafe { ptr.cast::<T>().read_unaligned() })
}

/// Parses a byte buffer containing zero or more `NETLINK_ROUTE` messages.
pub fn parse_netlink_messages(buf: &[u8]) -> Result<Vec<ParsedNetlinkMsg>, NetlinkParseError> {
    let mut out = Vec::new();
    let mut offset = 0_usize;

    while offset < buf.len() {
        let Some(rem) = buf.get(offset..) else {
            break;
        };
        if rem.len() < size_of::<NlMsgHdr>() {
            return Err(NetlinkParseError::TruncatedHeader);
        }
        let Some(ptr) = NonNull::new(rem.as_ptr().cast_mut()) else {
            return Err(NetlinkParseError::TruncatedHeader);
        };
        // SAFETY: `rem` has `rem.len() >= size_of::<NlMsgHdr>()` live initialized bytes.
        let hdr: NlMsgHdr = unsafe { read_unaligned_checked(ptr, rem.len()) }
            .ok_or(NetlinkParseError::TruncatedHeader)?;

        let msg_len = usize::try_from(hdr.nlmsg_len)
            .map_err(|_| NetlinkParseError::InvalidMessageLength(hdr.nlmsg_len))?;
        if msg_len < size_of::<NlMsgHdr>() || msg_len > rem.len() {
            return Err(NetlinkParseError::InvalidMessageLength(hdr.nlmsg_len));
        }

        let Some(payload) = rem.get(size_of::<NlMsgHdr>()..msg_len) else {
            return Err(NetlinkParseError::TruncatedPayload);
        };

        let parsed = parse_single_payload(hdr.nlmsg_type, payload)?;
        out.push(parsed);

        let aligned = nl_align_4(msg_len).ok_or(NetlinkParseError::AlignmentOverflow)?;
        if aligned >= rem.len() {
            break;
        }
        offset = offset
            .checked_add(aligned)
            .ok_or(NetlinkParseError::AlignmentOverflow)?;
    }

    Ok(out)
}

fn parse_single_payload(
    nlmsg_type: u16,
    payload: &[u8],
) -> Result<ParsedNetlinkMsg, NetlinkParseError> {
    match nlmsg_type {
        NLMSG_NOOP => Ok(ParsedNetlinkMsg::Noop),
        NLMSG_DONE => Ok(ParsedNetlinkMsg::Done),
        NLMSG_ERROR => {
            let Some(err_bytes) = payload.get(..4) else {
                return Err(NetlinkParseError::TruncatedPayload);
            };
            let arr: [u8; 4] = err_bytes
                .try_into()
                .map_err(|_| NetlinkParseError::TruncatedPayload)?;
            Ok(ParsedNetlinkMsg::Error(i32::from_ne_bytes(arr)))
        }
        RTM_NEWLINK | RTM_DELLINK => parse_link_payload(nlmsg_type == RTM_DELLINK, payload),
        RTM_NEWADDR | RTM_DELADDR => parse_addr_payload(nlmsg_type == RTM_DELADDR, payload),
        RTM_NEWROUTE | RTM_DELROUTE => parse_route_payload(nlmsg_type == RTM_DELROUTE, payload),
        other => Ok(ParsedNetlinkMsg::Other { nlmsg_type: other }),
    }
}

fn parse_link_payload(is_del: bool, payload: &[u8]) -> Result<ParsedNetlinkMsg, NetlinkParseError> {
    let hdr_len = size_of::<IfInfoMsg>();
    let Some(hdr_slice) = payload.get(..hdr_len) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    let Some(ptr) = NonNull::new(hdr_slice.as_ptr().cast_mut()) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    // SAFETY: `hdr_slice` is exactly `size_of::<IfInfoMsg>()` live initialized bytes.
    let info: IfInfoMsg = unsafe { read_unaligned_checked(ptr, hdr_slice.len()) }
        .ok_or(NetlinkParseError::TruncatedPayload)?;

    let index = u32::try_from(info.ifi_index).unwrap_or(0);
    let attrs_bytes = payload.get(hdr_len..).unwrap_or(&[]);
    let attrs = parse_rtattrs(attrs_bytes)?;
    let mut name = None;
    for (rta_type, data) in attrs {
        if rta_type == IFLA_IFNAME {
            let trimmed = match data.iter().position(|&b| b == 0) {
                Some(pos) => data.get(..pos).unwrap_or(data),
                None => data,
            };
            name = Some(String::from_utf8_lossy(trimmed).into_owned());
        }
    }

    Ok(ParsedNetlinkMsg::Link {
        is_del,
        index,
        flags: info.ifi_flags,
        name,
    })
}

fn parse_addr_payload(is_del: bool, payload: &[u8]) -> Result<ParsedNetlinkMsg, NetlinkParseError> {
    let hdr_len = size_of::<IfAddrMsg>();
    let Some(hdr_slice) = payload.get(..hdr_len) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    let Some(ptr) = NonNull::new(hdr_slice.as_ptr().cast_mut()) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    // SAFETY: `hdr_slice` is exactly `size_of::<IfAddrMsg>()` live initialized bytes.
    let addr_msg: IfAddrMsg = unsafe { read_unaligned_checked(ptr, hdr_slice.len()) }
        .ok_or(NetlinkParseError::TruncatedPayload)?;

    let attrs_bytes = payload.get(hdr_len..).unwrap_or(&[]);
    let attrs = parse_rtattrs(attrs_bytes)?;
    let mut local_ip: Option<IpAddr> = None;
    let mut peer_ip: Option<IpAddr> = None;
    for (rta_type, data) in attrs {
        if rta_type == IFA_LOCAL {
            local_ip = parse_linux_ip(addr_msg.ifa_family, data);
        } else if rta_type == IFA_ADDRESS {
            peer_ip = parse_linux_ip(addr_msg.ifa_family, data);
        }
    }

    Ok(ParsedNetlinkMsg::Addr {
        is_del,
        index: addr_msg.ifa_index,
        family: addr_msg.ifa_family,
        addr: local_ip.or(peer_ip),
    })
}

fn parse_route_payload(
    is_del: bool,
    payload: &[u8],
) -> Result<ParsedNetlinkMsg, NetlinkParseError> {
    let hdr_len = size_of::<RtMsg>();
    let Some(hdr_slice) = payload.get(..hdr_len) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    let Some(ptr) = NonNull::new(hdr_slice.as_ptr().cast_mut()) else {
        return Err(NetlinkParseError::TruncatedPayload);
    };
    // SAFETY: `hdr_slice` is exactly `size_of::<RtMsg>()` live initialized bytes.
    let rt_msg: RtMsg = unsafe { read_unaligned_checked(ptr, hdr_slice.len()) }
        .ok_or(NetlinkParseError::TruncatedPayload)?;

    let attrs_bytes = payload.get(hdr_len..).unwrap_or(&[]);
    let attrs = parse_rtattrs(attrs_bytes)?;
    let mut oif: Option<u32> = None;
    for (rta_type, data) in attrs {
        if rta_type == RTA_OIF
            && let Some(raw) = data.get(..4)
            && let Ok(arr) = <[u8; 4]>::try_from(raw)
        {
            let idx = u32::from_ne_bytes(arr);
            if idx != 0 {
                oif = Some(idx);
            }
        }
    }

    Ok(ParsedNetlinkMsg::Route {
        is_del,
        family: rt_msg.rtm_family,
        dst_len: rt_msg.rtm_dst_len,
        oif,
    })
}

fn parse_linux_ip(family: u8, bytes: &[u8]) -> Option<IpAddr> {
    match family {
        LINUX_AF_INET => {
            let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        LINUX_AF_INET6 => {
            let arr: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

/// Parses a slice of Netlink `rtattr` TLV attributes without reading past `buf`.
pub fn parse_rtattrs(buf: &[u8]) -> Result<Vec<(u16, &[u8])>, NetlinkParseError> {
    let mut out = Vec::new();
    let mut offset = 0_usize;
    let hdr_len = size_of::<RtAttrHdr>();

    while offset < buf.len() {
        let Some(rem) = buf.get(offset..) else {
            break;
        };
        if rem.len() < hdr_len {
            break;
        }
        let Some(ptr) = NonNull::new(rem.as_ptr().cast_mut()) else {
            return Err(NetlinkParseError::TruncatedPayload);
        };
        // SAFETY: `rem` has `rem.len() >= size_of::<RtAttrHdr>()` live initialized bytes.
        let rta: RtAttrHdr = unsafe { read_unaligned_checked(ptr, rem.len()) }
            .ok_or(NetlinkParseError::TruncatedPayload)?;
        let rta_len = usize::from(rta.rta_len);
        if rta_len < hdr_len || rta_len > rem.len() {
            return Err(NetlinkParseError::InvalidAttrLength(rta.rta_len));
        }
        let Some(data) = rem.get(hdr_len..rta_len) else {
            return Err(NetlinkParseError::InvalidAttrLength(rta.rta_len));
        };
        out.push((rta.rta_type, data));

        let aligned = nl_align_4(rta_len).ok_or(NetlinkParseError::AlignmentOverflow)?;
        if aligned >= rem.len() {
            break;
        }
        offset = offset
            .checked_add(aligned)
            .ok_or(NetlinkParseError::AlignmentOverflow)?;
    }

    Ok(out)
}

/// Serializes a `NETLINK_ROUTE` `RTM_GETLINK` or `RTM_GETADDR` dump request.
#[must_use]
pub fn encode_route_dump_request(nlmsg_type: u16, seq: u32, family: u8) -> [u8; 20] {
    let mut buf = [0_u8; 20];
    let len_bytes = 20_u32.to_ne_bytes();
    let type_bytes = nlmsg_type.to_ne_bytes();
    let flags_bytes = (NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes();
    let seq_bytes = seq.to_ne_bytes();
    let pid_bytes = 0_u32.to_ne_bytes();

    if let Some(dst) = buf.get_mut(0..4) {
        dst.copy_from_slice(&len_bytes);
    }
    if let Some(dst) = buf.get_mut(4..6) {
        dst.copy_from_slice(&type_bytes);
    }
    if let Some(dst) = buf.get_mut(6..8) {
        dst.copy_from_slice(&flags_bytes);
    }
    if let Some(dst) = buf.get_mut(8..12) {
        dst.copy_from_slice(&seq_bytes);
    }
    if let Some(dst) = buf.get_mut(12..16) {
        dst.copy_from_slice(&pid_bytes);
    }
    if let Some(slot) = buf.get_mut(16) {
        *slot = family;
    }
    buf
}

#[cfg(test)]
mod tests {
    use core::mem::align_of;

    use super::*;

    fn push_nlmsg_link(dst: &mut Vec<u8>, index: i32, flags: u32, name: &str, is_del: bool) {
        let msg_start = dst.len();
        let name_bytes = name.as_bytes();
        let attr_raw_len = 4_usize.saturating_add(name_bytes.len()).saturating_add(1);
        let attr_aligned_len = nl_align_4(attr_raw_len).unwrap_or(0);
        let msg_len = 16_usize.saturating_add(16).saturating_add(attr_aligned_len);

        dst.extend_from_slice(&(u32::try_from(msg_len).unwrap_or(0)).to_ne_bytes());
        dst.extend_from_slice(&(if is_del { RTM_DELLINK } else { RTM_NEWLINK }).to_ne_bytes());
        dst.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
        dst.extend_from_slice(&1_u32.to_ne_bytes());
        dst.extend_from_slice(&0_u32.to_ne_bytes());

        // ifinfomsg (16 bytes)
        dst.push(0); // family
        dst.push(0); // pad
        dst.extend_from_slice(&0_u16.to_ne_bytes()); // type
        dst.extend_from_slice(&index.to_ne_bytes());
        dst.extend_from_slice(&flags.to_ne_bytes());
        dst.extend_from_slice(&0_u32.to_ne_bytes()); // change

        // rtattr IFLA_IFNAME
        dst.extend_from_slice(&(u16::try_from(attr_raw_len).unwrap_or(0)).to_ne_bytes());
        dst.extend_from_slice(&IFLA_IFNAME.to_ne_bytes());
        dst.extend_from_slice(name_bytes);
        dst.push(0);
        while !dst.len().saturating_sub(msg_start).is_multiple_of(4) {
            dst.push(0);
        }
    }

    fn push_nlmsg_addr(dst: &mut Vec<u8>, index: u32, ip: IpAddr, is_del: bool) {
        let msg_start = dst.len();
        let (family, addr_bytes): (u8, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (LINUX_AF_INET, v4.octets().to_vec()),
            IpAddr::V6(v6) => (LINUX_AF_INET6, v6.octets().to_vec()),
        };
        let attr_raw_len = 4_usize.saturating_add(addr_bytes.len());
        let attr_aligned = nl_align_4(attr_raw_len).unwrap_or(0);
        let msg_len = 16_usize.saturating_add(8).saturating_add(attr_aligned);

        dst.extend_from_slice(&(u32::try_from(msg_len).unwrap_or(0)).to_ne_bytes());
        dst.extend_from_slice(&(if is_del { RTM_DELADDR } else { RTM_NEWADDR }).to_ne_bytes());
        dst.extend_from_slice(&NLM_F_MULTI.to_ne_bytes());
        dst.extend_from_slice(&2_u32.to_ne_bytes());
        dst.extend_from_slice(&0_u32.to_ne_bytes());

        // ifaddrmsg (8 bytes)
        dst.push(family);
        dst.push(24);
        dst.push(0);
        dst.push(0);
        dst.extend_from_slice(&index.to_ne_bytes());

        // rtattr IFA_LOCAL
        dst.extend_from_slice(&(u16::try_from(attr_raw_len).unwrap_or(0)).to_ne_bytes());
        dst.extend_from_slice(&IFA_LOCAL.to_ne_bytes());
        dst.extend_from_slice(&addr_bytes);
        while !dst.len().saturating_sub(msg_start).is_multiple_of(4) {
            dst.push(0);
        }
    }

    #[test]
    fn miri_netlink_struct_layouts_and_alignment() {
        assert_eq!(size_of::<NlMsgHdr>(), 16);
        assert_eq!(align_of::<NlMsgHdr>(), 4);
        assert_eq!(size_of::<IfInfoMsg>(), 16);
        assert_eq!(align_of::<IfInfoMsg>(), 4);
        assert_eq!(size_of::<IfAddrMsg>(), 8);
        assert_eq!(align_of::<IfAddrMsg>(), 4);
        assert_eq!(size_of::<RtAttrHdr>(), 4);
        assert_eq!(align_of::<RtAttrHdr>(), 2);

        assert_eq!(nl_align_4(0), Some(0));
        assert_eq!(nl_align_4(1), Some(4));
        assert_eq!(nl_align_4(4), Some(4));
        assert_eq!(nl_align_4(5), Some(8));
        assert_eq!(nl_align_4(usize::MAX), None);
    }

    #[test]
    fn miri_netlink_unaligned_message_and_rtattr_parsing() {
        let mut raw = Vec::new();
        // Deliberately shift base alignment by 1 byte to exercise unaligned reads under Miri.
        raw.push(0xAA);
        let start = raw.len();
        push_nlmsg_link(&mut raw, 7, 0x1043, "wg-vpn0", false);
        push_nlmsg_addr(&mut raw, 7, IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2)), false);
        push_nlmsg_addr(
            &mut raw,
            7,
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            true,
        );
        // Append NLMSG_DONE
        raw.extend_from_slice(&16_u32.to_ne_bytes());
        raw.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        raw.extend_from_slice(&0_u16.to_ne_bytes());
        raw.extend_from_slice(&3_u32.to_ne_bytes());
        raw.extend_from_slice(&0_u32.to_ne_bytes());

        let slice = raw.get(start..).unwrap_or(&[]);
        let parsed = parse_netlink_messages(slice);
        assert_eq!(
            parsed,
            Ok(vec![
                ParsedNetlinkMsg::Link {
                    is_del: false,
                    index: 7,
                    flags: 0x1043,
                    name: Some("wg-vpn0".to_owned()),
                },
                ParsedNetlinkMsg::Addr {
                    is_del: false,
                    index: 7,
                    family: LINUX_AF_INET,
                    addr: Some(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 2))),
                },
                ParsedNetlinkMsg::Addr {
                    is_del: true,
                    index: 7,
                    family: LINUX_AF_INET6,
                    addr: Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))),
                },
                ParsedNetlinkMsg::Done,
            ])
        );
    }

    #[test]
    fn miri_netlink_rejects_malformed_and_truncated_frames() {
        // Truncated header
        assert_eq!(
            parse_netlink_messages(&[1, 2, 3]),
            Err(NetlinkParseError::TruncatedHeader)
        );
        // Zero nlmsg_len -> InvalidMessageLength(0)
        let zero_len = [0_u8; 16];
        assert_eq!(
            parse_netlink_messages(&zero_len),
            Err(NetlinkParseError::InvalidMessageLength(0))
        );
        // Huge nlmsg_len exceeding buffer
        let mut huge = [0_u8; 16];
        if let Some(slot) = huge.get_mut(0..4) {
            slot.copy_from_slice(&u32::MAX.to_ne_bytes());
        }
        assert_eq!(
            parse_netlink_messages(&huge),
            Err(NetlinkParseError::InvalidMessageLength(u32::MAX))
        );

        // Invalid rtattr length (< 4)
        let mut bad_attr = Vec::new();
        bad_attr.extend_from_slice(&28_u32.to_ne_bytes()); // nlmsg_len = 16 + 8 + 4
        bad_attr.extend_from_slice(&RTM_NEWADDR.to_ne_bytes());
        bad_attr.extend_from_slice(&0_u16.to_ne_bytes());
        bad_attr.extend_from_slice(&1_u32.to_ne_bytes());
        bad_attr.extend_from_slice(&0_u32.to_ne_bytes());
        bad_attr.extend_from_slice(&[LINUX_AF_INET, 24, 0, 0, 1, 0, 0, 0]);
        bad_attr.extend_from_slice(&2_u16.to_ne_bytes()); // rta_len = 2 (< 4!)
        bad_attr.extend_from_slice(&IFA_LOCAL.to_ne_bytes());
        assert_eq!(
            parse_netlink_messages(&bad_attr),
            Err(NetlinkParseError::InvalidAttrLength(2))
        );
    }

    fn push_nlmsg_route(
        buf: &mut Vec<u8>,
        is_del: bool,
        family: u8,
        dst_len: u8,
        oif: Option<u32>,
    ) {
        let nlmsg_type = if is_del { RTM_DELROUTE } else { RTM_NEWROUTE };
        let attr_len: usize = if oif.is_some() { 8 } else { 0 };
        let total = 16_usize
            .saturating_add(size_of::<RtMsg>())
            .saturating_add(attr_len);
        let total_u32 = u32::try_from(total).unwrap_or(0);
        buf.extend_from_slice(&total_u32.to_ne_bytes());
        buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
        buf.extend_from_slice(&0_u16.to_ne_bytes());
        buf.extend_from_slice(&1_u32.to_ne_bytes());
        buf.extend_from_slice(&0_u32.to_ne_bytes());
        // struct rtmsg (12 bytes)
        buf.extend_from_slice(&[family, dst_len, 0, 0, 254, 0, 0, 1]);
        buf.extend_from_slice(&0_u32.to_ne_bytes());
        if let Some(if_idx) = oif {
            buf.extend_from_slice(&8_u16.to_ne_bytes());
            buf.extend_from_slice(&RTA_OIF.to_ne_bytes());
            buf.extend_from_slice(&if_idx.to_ne_bytes());
        }
    }

    #[test]
    fn miri_netlink_parses_routes_with_and_without_oif() {
        let mut raw = Vec::new();
        push_nlmsg_route(&mut raw, false, LINUX_AF_INET, 0, Some(9));
        push_nlmsg_route(&mut raw, true, LINUX_AF_INET6, 64, Some(3));
        push_nlmsg_route(&mut raw, false, LINUX_AF_INET, 0, None);
        // Zero RTA_OIF index must normalize to `None`.
        push_nlmsg_route(&mut raw, false, LINUX_AF_INET, 24, Some(0));

        let parsed = parse_netlink_messages(&raw);
        assert_eq!(
            parsed,
            Ok(vec![
                ParsedNetlinkMsg::Route {
                    is_del: false,
                    family: LINUX_AF_INET,
                    dst_len: 0,
                    oif: Some(9),
                },
                ParsedNetlinkMsg::Route {
                    is_del: true,
                    family: LINUX_AF_INET6,
                    dst_len: 64,
                    oif: Some(3),
                },
                ParsedNetlinkMsg::Route {
                    is_del: false,
                    family: LINUX_AF_INET,
                    dst_len: 0,
                    oif: None,
                },
                ParsedNetlinkMsg::Route {
                    is_del: false,
                    family: LINUX_AF_INET,
                    dst_len: 24,
                    oif: None,
                },
            ])
        );
    }

    #[test]
    fn miri_netlink_rejects_truncated_route_payload() {
        let mut raw = Vec::new();
        // nlmsg_len = 16 + 4 (truncated rtmsg, < 12 bytes)
        raw.extend_from_slice(&20_u32.to_ne_bytes());
        raw.extend_from_slice(&RTM_NEWROUTE.to_ne_bytes());
        raw.extend_from_slice(&0_u16.to_ne_bytes());
        raw.extend_from_slice(&1_u32.to_ne_bytes());
        raw.extend_from_slice(&0_u32.to_ne_bytes());
        raw.extend_from_slice(&[LINUX_AF_INET, 0, 0, 0]);
        assert_eq!(
            parse_netlink_messages(&raw),
            Err(NetlinkParseError::TruncatedPayload)
        );
    }
}
