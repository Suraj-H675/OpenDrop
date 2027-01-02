//! Synthetic conversion of official Windows projection structures only.
//! No operating-system query, socket, identity, or network authority.
use super::{LinkSnapshot, RouteSnapshot, WifiFacts};
use std::net::Ipv4Addr;
use windows::Win32::{
    NetworkManagement::{
        IpHelper::{MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_UNICASTIPADDRESS_ROW},
        Ndis::{
            IfOperStatusUp, MediaConnectStateConnected, NdisMediumNative802_11,
            NdisPhysicalMediumNative802_11, NET_IF_ADMIN_STATUS_UP, NET_LUID_LH, TUNNEL_TYPE_NONE,
        },
    },
    Networking::WinSock::{
        IpDadStatePreferred, AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
    },
};

#[path = "windows_nearby_readiness.rs"]
mod readiness;

const MAX_INTERFACES: usize = 1024;
const MAX_IPV4_ROWS: usize = 4096;

// The native API uses a network-order IPv4 address in host memory, not a
// host-order numeric IPv4 value. Do not reinterpret a v6 or unknown union.
fn ipv4(address: SOCKADDR_INET) -> Option<Ipv4Addr> {
    if unsafe { address.si_family } != AF_INET {
        return None;
    }
    let v4 = unsafe { address.Ipv4 };
    if v4.sin_port != 0 {
        return None;
    }
    Some(Ipv4Addr::from(
        unsafe { v4.sin_addr.S_un.S_addr }.to_ne_bytes(),
    ))
}

fn wifi_facts(row: &MIB_IF_ROW2) -> WifiFacts {
    let flags = row.InterfaceAndOperStatusFlags._bitfield;
    WifiFacts {
        ieee80211: row.Type == 71,
        native_medium: row.MediaType == NdisMediumNative802_11,
        native_physical_medium: row.PhysicalMediumType == NdisPhysicalMediumNative802_11,
        hardware: flags & 1 != 0,
        connector: flags & 4 != 0,
        up: row.OperStatus == IfOperStatusUp
            && row.AdminStatus == NET_IF_ADMIN_STATUS_UP
            && row.MediaConnectState == MediaConnectStateConnected,
        filter: flags & 2 != 0,
        tunnel: row.TunnelType != TUNNEL_TYPE_NONE,
        endpoint: flags & 128 != 0,
        not_authenticated: flags & 8 != 0,
        media_disconnected: flags & 16 != 0,
        paused: flags & 32 != 0,
        low_power: flags & 64 != 0,
    }
}

fn normalize(
    interfaces: &[MIB_IF_ROW2],
    addresses: &[MIB_UNICASTIPADDRESS_ROW],
) -> Option<Vec<LinkSnapshot>> {
    if interfaces.len() > MAX_INTERFACES || addresses.len() > MAX_IPV4_ROWS {
        return None;
    }
    // Each index and LUID must independently identify one interface.
    let mut by_index = std::collections::BTreeMap::new();
    let mut luids = std::collections::BTreeSet::new();
    for row in interfaces {
        let luid = unsafe { row.InterfaceLuid.Value };
        let index = row.InterfaceIndex;
        if luid == 0
            || index == 0
            || !luids.insert(luid)
            || by_index.insert(index, (luid, wifi_facts(row))).is_some()
        {
            return None;
        }
    }
    let mut links = Vec::with_capacity(addresses.len());
    for row in addresses {
        let luid = unsafe { row.InterfaceLuid.Value };
        let index = row.InterfaceIndex;
        let (expected_luid, facts) = *by_index.get(&index)?;
        let source = ipv4(row.Address)?;
        if luid != expected_luid || row.OnLinkPrefixLength > 32 {
            return None;
        }
        // Keep every IPv4 row, even unusable ones, to preserve ambiguity
        // evidence. An invalid address must never create a Wi-Fi candidate.
        let usable = !row.SkipAsSource
            && row.DadState == IpDadStatePreferred
            && row.ValidLifetime > 0
            && row.PreferredLifetime > 0
            && row.PreferredLifetime <= row.ValidLifetime;
        links.push(LinkSnapshot {
            luid,
            index,
            source,
            prefix: row.OnLinkPrefixLength,
            wifi: usable.then_some(facts),
        });
    }
    // The OS may return a different row order; compare exact relevant fields,
    // not time-varying counters. Conflicting equal sort keys conservatively
    // remain unstable or are rejected by the qualification policy.
    links.sort_by_key(|row| (row.luid, row.index, row.source, row.prefix));
    Some(links)
}

fn stable_links(
    before: Option<Vec<LinkSnapshot>>,
    after: Option<Vec<LinkSnapshot>>,
) -> Option<Vec<LinkSnapshot>> {
    let before = before?;
    let after = after?;
    (before == after).then_some(after)
}

fn route_snapshot(
    generation: u64,
    destination: Ipv4Addr,
    best_source: SOCKADDR_INET,
    route: MIB_IPFORWARD_ROW2,
) -> Option<RouteSnapshot> {
    let luid = unsafe { route.InterfaceLuid.Value };
    if generation == 0
        || luid == 0
        || route.InterfaceIndex == 0
        || route.Loopback
        || route.ValidLifetime == 0
        || route.DestinationPrefix.PrefixLength > 32
    {
        return None;
    }
    Some(RouteSnapshot {
        generation,
        query_destination: destination,
        source: ipv4(best_source)?,
        luid,
        index: route.InterfaceIndex,
        network: ipv4(route.DestinationPrefix.Prefix)?,
        prefix: route.DestinationPrefix.PrefixLength,
        next_hop: ipv4(route.NextHop)?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_nearby_policy::select_receiver_link;
    use std::net::SocketAddrV4;
    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 3);
    const BROADCAST: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 255);
    const NETWORK: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 0);

    pub(super) fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
        SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        }
    }
    pub(super) fn link() -> MIB_IF_ROW2 {
        let mut row = MIB_IF_ROW2::default();
        row.InterfaceLuid = NET_LUID_LH { Value: 17 };
        row.InterfaceIndex = 9;
        row.Type = 71;
        row.TunnelType = TUNNEL_TYPE_NONE;
        row.MediaType = NdisMediumNative802_11;
        row.PhysicalMediumType = NdisPhysicalMediumNative802_11;
        row.InterfaceAndOperStatusFlags._bitfield = 0b0000_0101;
        row.OperStatus = IfOperStatusUp;
        row.AdminStatus = NET_IF_ADMIN_STATUS_UP;
        row.MediaConnectState = MediaConnectStateConnected;
        row
    }
    pub(super) fn address() -> MIB_UNICASTIPADDRESS_ROW {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        row.Address = sockaddr(LOCAL);
        row.InterfaceLuid = NET_LUID_LH { Value: 17 };
        row.InterfaceIndex = 9;
        row.OnLinkPrefixLength = 24;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = 600;
        row.PreferredLifetime = 500;
        row.SkipAsSource = false;
        row
    }
    pub(super) fn route() -> MIB_IPFORWARD_ROW2 {
        let mut row = MIB_IPFORWARD_ROW2::default();
        row.InterfaceLuid = NET_LUID_LH { Value: 17 };
        row.InterfaceIndex = 9;
        row.DestinationPrefix.Prefix = sockaddr(NETWORK);
        row.DestinationPrefix.PrefixLength = 24;
        row.NextHop = sockaddr(Ipv4Addr::UNSPECIFIED);
        row.ValidLifetime = 600;
        row
    }

    #[test]
    fn projected_ipv4_wifi_route_and_endpoints_are_exact() {
        let links = stable_links(
            normalize(&[link()], &[address()]),
            normalize(&[link()], &[address()]),
        )
        .unwrap();
        let plan = select_receiver_link(1, &links).unwrap();
        assert_eq!(*plan.listen.ip(), LOCAL);
        assert_eq!(*plan.announce.ip(), BROADCAST);
        let ad = route_snapshot(1, BROADCAST, sockaddr(LOCAL), route()).unwrap();
        assert!(plan.permits_announcement(1, &links, ad));
        let peer = route_snapshot(1, PEER, sockaddr(LOCAL), route()).unwrap();
        assert!(plan.permits_peer(1, &links, plan.listen, SocketAddrV4::new(PEER, 55000), peer));
    }

    #[test]
    fn projected_link_flags_and_address_lifetimes_never_fabricate_wifi() {
        for bits in [0, 1, 4, 7, 13, 21, 37, 69, 133] {
            let mut row = link();
            row.InterfaceAndOperStatusFlags._bitfield = bits;
            let links = normalize(&[row], &[address()]).unwrap();
            assert!(select_receiver_link(1, &links).is_none());
        }
        for row in [
            MIB_IF_ROW2 { Type: 6, ..link() },
            MIB_IF_ROW2 {
                AdminStatus: Default::default(),
                ..link()
            },
            MIB_IF_ROW2 {
                MediaConnectState: Default::default(),
                ..link()
            },
            MIB_IF_ROW2 {
                OperStatus: Default::default(),
                ..link()
            },
            MIB_IF_ROW2 {
                MediaType: Default::default(),
                ..link()
            },
            MIB_IF_ROW2 {
                PhysicalMediumType: Default::default(),
                ..link()
            },
        ] {
            assert!(select_receiver_link(1, &normalize(&[row], &[address()]).unwrap()).is_none());
        }
        for row in [
            MIB_UNICASTIPADDRESS_ROW {
                SkipAsSource: true,
                ..address()
            },
            MIB_UNICASTIPADDRESS_ROW {
                DadState: Default::default(),
                ..address()
            },
            MIB_UNICASTIPADDRESS_ROW {
                PreferredLifetime: 0,
                ..address()
            },
            MIB_UNICASTIPADDRESS_ROW {
                ValidLifetime: 0,
                ..address()
            },
            MIB_UNICASTIPADDRESS_ROW {
                PreferredLifetime: 601,
                ..address()
            },
        ] {
            let links = normalize(&[link()], &[row]).unwrap();
            assert_eq!(links.len(), 1);
            assert!(select_receiver_link(1, &links).is_none());
        }
    }

    #[test]
    fn projected_join_conflicts_bad_family_and_snapshot_change_refuse() {
        let mut non_address = address();
        let mut sock = unsafe { non_address.Address.Ipv4 };
        sock.sin_port = 1;
        non_address.Address = SOCKADDR_INET { Ipv4: sock };
        assert!(normalize(&[link()], &[non_address]).is_none());
        assert!(normalize(
            &[link()],
            &[MIB_UNICASTIPADDRESS_ROW {
                OnLinkPrefixLength: 33,
                ..address()
            }]
        )
        .is_none());
        assert!(normalize(
            &[MIB_IF_ROW2 {
                InterfaceIndex: 0,
                ..link()
            }],
            &[]
        )
        .is_none());
        assert!(normalize(
            &[MIB_IF_ROW2 {
                InterfaceLuid: NET_LUID_LH { Value: 0 },
                ..link()
            }],
            &[]
        )
        .is_none());
        assert!(normalize(&[link(), link()], &[address()]).is_none());
        assert!(normalize(&[], &[address()]).is_none());
        assert!(normalize(
            &[link()],
            &[MIB_UNICASTIPADDRESS_ROW {
                InterfaceIndex: 10,
                ..address()
            }]
        )
        .is_none());
        assert!(normalize(
            &[link()],
            &[MIB_UNICASTIPADDRESS_ROW {
                InterfaceLuid: NET_LUID_LH { Value: 18 },
                ..address()
            }]
        )
        .is_none());
        assert!(normalize(
            &[link()],
            &[MIB_UNICASTIPADDRESS_ROW {
                Address: SOCKADDR_INET {
                    si_family: AF_INET6
                },
                ..address()
            }]
        )
        .is_none());
        let different = MIB_UNICASTIPADDRESS_ROW {
            Address: sockaddr(PEER),
            ..address()
        };
        let multiple = normalize(&[link()], &[address(), different]).unwrap();
        assert_eq!(multiple.len(), 2);
        assert!(select_receiver_link(1, &multiple).is_none());
        assert!(stable_links(
            normalize(&[link()], &[address()]),
            normalize(&[link()], &[different])
        )
        .is_none());
        assert!(stable_links(
            normalize(&[link()], &[address(), different]),
            normalize(&[link()], &[different, address()])
        )
        .is_some());
    }

    #[test]
    fn projected_route_bad_family_expired_loopback_and_wrong_witness_refused() {
        let links = normalize(&[link()], &[address()]).unwrap();
        let plan = select_receiver_link(1, &links).unwrap();
        for row in [
            MIB_IPFORWARD_ROW2 {
                Loopback: true,
                ..route()
            },
            MIB_IPFORWARD_ROW2 {
                ValidLifetime: 0,
                ..route()
            },
            MIB_IPFORWARD_ROW2 {
                NextHop: SOCKADDR_INET {
                    si_family: AF_INET6,
                },
                ..route()
            },
        ] {
            assert!(route_snapshot(1, BROADCAST, sockaddr(LOCAL), row).is_none());
        }
        assert!(route_snapshot(
            1,
            BROADCAST,
            SOCKADDR_INET {
                si_family: AF_INET6
            },
            route()
        )
        .is_none());
        for row in [
            MIB_IPFORWARD_ROW2 {
                InterfaceIndex: 10,
                ..route()
            },
            MIB_IPFORWARD_ROW2 {
                InterfaceLuid: NET_LUID_LH { Value: 18 },
                ..route()
            },
            MIB_IPFORWARD_ROW2 {
                NextHop: sockaddr(PEER),
                ..route()
            },
        ] {
            let witness = route_snapshot(1, BROADCAST, sockaddr(LOCAL), row).unwrap();
            assert!(!plan.permits_announcement(1, &links, witness));
        }
        assert!(!plan.permits_announcement(
            1,
            &links,
            route_snapshot(1, BROADCAST, sockaddr(PEER), route()).unwrap()
        ));
    }
}
