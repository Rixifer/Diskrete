#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bt_app::desktop::DeepLinkIntake;
use bt_core::automation::RssEpisodeFilter;
use bt_state::redact::{redact_sensitive, redact_url};
use bt_wire::IpBlocklist;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };

    // 1. PeerGuardian .p2p / CIDR / range IP blocklist parser + v4-mapped IPv6 normalization.
    let mut bl = IpBlocklist::new();
    let _ = bl.add_p2p_rules(text);
    if let Ok(ip) = text.trim().parse::<IpAddr>() {
        bl.add_ip(ip);
        let prefix = data.first().copied().unwrap_or(0);
        let _ = bl.add_cidr(ip, prefix);
        let _ = bl.add_range(ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    }
    let _ = bl.is_blocked(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
    let _ = bl.is_blocked(IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped()));
    let _ = bl.is_blocked(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));

    // 2. RSS episode filter parser & matcher.
    if let Ok(filter) = RssEpisodeFilter::parse(text) {
        let _ = filter.matches_title("Show.Name.S01E02.1080p.mkv");
        let _ = filter.matches_title(text);
    }

    // 3. Log/URL/header redaction engine.
    let redacted_text = redact_sensitive(text);
    let _ = redact_sensitive(&redacted_text);
    let redacted_u = redact_url(text);
    let _ = redact_url(&redacted_u);

    // 4. Desktop deep-link / file:// / UNC / control-char parser.
    let _ = DeepLinkIntake::is_safe_deep_link_arg(text);
    if text.len() <= 4096 {
        let lower = text.trim().to_ascii_lowercase();
        let touches_local_fs = !lower.starts_with("magnet:")
            && !lower.starts_with("file://")
            && lower.ends_with(".torrent");
        if !touches_local_fs || !std::path::Path::new(text.trim()).exists() {
            let _ = DeepLinkIntake::parse_arg(text, 64 * 1024);
        }
    }
});
