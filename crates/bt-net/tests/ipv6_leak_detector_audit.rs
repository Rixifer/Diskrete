//! Audit regressions for the IPv6 leak-risk detector behind the privacy health pill.
//!
//! Pure policy/snapshot checks: no sockets are opened.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use bt_net::{
    AddressFamilyPolicy, CompartmentPolicy, DnsPolicy, InterfaceIndex, detect_ipv6_leak_risk,
};
use bt_sys::OsInterfaceInfo;

const TUNNEL: &str = "wg0";

fn iface(index: u32, name: &str, is_up: bool, v4: &[Ipv4Addr], v6: &[Ipv6Addr]) -> OsInterfaceInfo {
    OsInterfaceInfo {
        index: InterfaceIndex(index),
        name: name.to_owned(),
        is_up,
        ipv4_addrs: v4.to_vec(),
        ipv6_addrs: v6.to_vec(),
        dns_servers: Vec::new(),
        os_luid: None,
        os_guid: None,
    }
}

fn vpn_policy(
    address_family: AddressFamilyPolicy,
    suppress_v6_if_v4_only: bool,
) -> CompartmentPolicy {
    CompartmentPolicy::VpnInterface {
        if_name: TUNNEL.to_owned(),
        address_family,
        strict_kill_switch: true,
        suppress_v6_if_v4_only,
        dns_policy: DnsPolicy::InterfaceDnsOnly,
    }
}

fn tunnel_v4() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(10, 64, 0, 2)]
}

fn physical_dual_stack() -> OsInterfaceInfo {
    iface(
        7,
        "Ethernet",
        true,
        &[Ipv4Addr::new(192, 168, 1, 20)],
        &[Ipv6Addr::new(0x2a01, 0x4f8, 0x1c1c, 0x11aa, 0, 0, 0, 0x10)],
    )
}

#[test]
fn unique_local_tunnel_ipv6_is_dual_stack_not_a_leak_risk() {
    // NAT66 tunnels hand the client a unique-local (fc00::/7) address; IPv6 does flow through
    // the tunnel, so the pill must not report "exposed" forever.
    let ula_tunnel = iface(
        6,
        TUNNEL,
        true,
        &tunnel_v4(),
        &[Ipv6Addr::new(
            0xfc00, 0xbbbb, 0xbbbb, 0xbb01, 0, 0, 0x12, 0x3456,
        )],
    );
    let policy = vpn_policy(AddressFamilyPolicy::AutoFromInterface, false);
    assert!(!detect_ipv6_leak_risk(
        &policy,
        &[ula_tunnel, physical_dual_stack()]
    ));
}

#[test]
fn link_local_only_tunnel_is_still_ipv4_only() {
    // Every up interface auto-configures fe80::/10; that must not hide a real IPv4-only tunnel.
    let ll_tunnel = iface(
        6,
        TUNNEL,
        true,
        &tunnel_v4(),
        &[Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x1234, 0x56ff, 0xfe78, 0x9abc,
        )],
    );
    let policy = vpn_policy(AddressFamilyPolicy::AutoFromInterface, false);
    assert!(detect_ipv6_leak_risk(
        &policy,
        &[ll_tunnel, physical_dual_stack()]
    ));
}

#[test]
fn only_globally_routable_ipv6_on_another_up_interface_counts() {
    let v4_tunnel = iface(6, TUNNEL, true, &tunnel_v4(), &[]);
    let policy = vpn_policy(AddressFamilyPolicy::AutoFromInterface, false);

    let quiet_neighbours = [
        // Link-local only (no router advertisement on the LAN).
        iface(
            7,
            "Ethernet",
            true,
            &[Ipv4Addr::new(192, 168, 1, 20)],
            &[Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x20)],
        ),
        // Unique-local only (isolated lab / container bridge).
        iface(
            8,
            "br-lab",
            true,
            &[],
            &[Ipv6Addr::new(0xfd12, 0x3456, 0x789a, 1, 0, 0, 0, 1)],
        ),
        // Global IPv6, but the adapter is administratively down.
        iface(
            9,
            "Wi-Fi",
            false,
            &[],
            &[Ipv6Addr::new(0x2a01, 0x4f8, 0, 0, 0, 0, 0, 0x99)],
        ),
        iface(
            1,
            "lo",
            true,
            &[Ipv4Addr::LOCALHOST],
            &[Ipv6Addr::LOCALHOST],
        ),
    ];
    let mut snapshot = vec![v4_tunnel.clone()];
    snapshot.extend(quiet_neighbours);
    assert!(!detect_ipv6_leak_risk(&policy, &snapshot));

    // Transition technologies give the host a globally routable source address too.
    for global in [
        Ipv6Addr::new(0x2001, 0, 0x4136, 0xe378, 0x8000, 0x63bf, 0x3fff, 0xfdd2), // Teredo
        Ipv6Addr::new(0x2002, 0xc000, 0x0204, 0, 0, 0, 0, 1),                     // 6to4
    ] {
        let neighbour = iface(10, "tunnel-adapter", true, &[], &[global]);
        assert!(
            detect_ipv6_leak_risk(&policy, &[v4_tunnel.clone(), neighbour]),
            "{global} is globally routable outside the tunnel"
        );
    }
}

#[test]
fn detector_is_scoped_to_auto_family_vpn_policies_with_an_up_tunnel() {
    let v4_tunnel = iface(6, TUNNEL, true, &tunnel_v4(), &[]);
    let snapshot = [v4_tunnel, physical_dual_stack()];

    assert!(detect_ipv6_leak_risk(
        &vpn_policy(AddressFamilyPolicy::AutoFromInterface, false),
        &snapshot
    ));
    for policy in [
        vpn_policy(AddressFamilyPolicy::AutoFromInterface, true),
        vpn_policy(AddressFamilyPolicy::Ipv4Only, false),
        vpn_policy(AddressFamilyPolicy::Ipv6Only, false),
        CompartmentPolicy::Clearnet {
            dns_policy: DnsPolicy::InterfaceDnsOnly,
        },
        CompartmentPolicy::I2pSam {
            sam_endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, 7656)),
        },
    ] {
        assert!(!detect_ipv6_leak_risk(&policy, &snapshot), "{policy:?}");
    }

    // A tunnel that is down or gone is the kill switch's job (`compartment_ready == false`),
    // not an IPv6 advisory.
    let down_tunnel = iface(6, TUNNEL, false, &tunnel_v4(), &[]);
    let auto = vpn_policy(AddressFamilyPolicy::AutoFromInterface, false);
    assert!(!detect_ipv6_leak_risk(
        &auto,
        &[down_tunnel, physical_dual_stack()]
    ));
    assert!(!detect_ipv6_leak_risk(&auto, &[physical_dual_stack()]));
}
