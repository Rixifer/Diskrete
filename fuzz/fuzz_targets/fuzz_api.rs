#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use bt_api::{
    CidrPrefix, RbacScope, SecurityConfig, TrustedProxyHeader, parse_http_range_header,
    parse_http_request_head, try_decode_ws_frame,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. RFC 6455 WebSocket frame decoder (masked and unmasked paths + bounds enforcement).
    let _ = try_decode_ws_frame(data, true);
    let _ = try_decode_ws_frame(data, false);

    // 2. Strict HTTP/1.x request-head parser (request-line smuggling, duplicate headers, caps).
    let sec_base = SecurityConfig {
        allowed_hosts: vec![
            "127.0.0.1".to_owned(),
            "localhost:8443".to_owned(),
            "[::1]".to_owned(),
            "remote.example.com".to_owned(),
        ],
        allowed_origins: vec!["https://remote.example.com".to_owned()],
        base_url: Some("https://remote.example.com/bt".to_owned()),
        trusted_proxy_cidrs: vec![CidrPrefix::V4 {
            network: u32::from(Ipv4Addr::new(10, 0, 0, 0)),
            mask: 0xFF00_0000,
        }],
        trusted_proxy_header: TrustedProxyHeader::Forwarded,
        approved_save_roots: vec![PathBuf::from("/approved")],
        allow_standard_remote_delete_files: false,
        require_local_ipc_auth: false,
        enable_qbt_compat: false,
        overlay_authorities: Vec::new(),
    };

    if let Ok(head) = parse_http_request_head(data) {
        let host = head.headers.get("host").map(String::as_str);
        let _ = sec_base.strip_base_path(&head.raw_target);
        let _ = sec_base.resolve_client_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), &head.headers);
        if let Ok(validated_host) = sec_base.validate_host_header(host, false) {
            let _ = sec_base.validate_csrf_and_origin(
                &head.method,
                &validated_host,
                &head.headers,
                false,
                true,
                true,
            );
        }
    }

    // 3. RFC 9110 Range header + SecurityConfig Host/Origin/CIDR/BASE_URL/save-path validators.
    let _ = parse_http_range_header(None, 0);
    if let Ok(text) = core::str::from_utf8(data) {
        for total_len in [0_u64, 1, 16_384, u64::MAX] {
            let _ = parse_http_range_header(Some(text), total_len);
        }

        if let Ok(cidr) = CidrPrefix::parse(text) {
            let _ = cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
            let _ = cidr.contains(IpAddr::V6(Ipv6Addr::LOCALHOST));
        }

        let mut sec_dyn = sec_base;
        sec_dyn.base_url = Some(text.to_owned());
        let _ = sec_dyn.normalized_base_origin_and_prefix();
        let _ = sec_dyn.strip_base_path(text);
        let _ = sec_dyn.validate_host_header(Some(text), false);
        let _ = sec_dyn.validate_host_header(Some(text), true);
        let _ = sec_dyn.validate_save_path(text, RbacScope::StandardRemote);
        let _ = sec_dyn.validate_save_path(text, RbacScope::Admin);
    }
});
