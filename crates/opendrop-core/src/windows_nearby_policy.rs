//! Pure, conservative Windows receiver link-policy contract. These supplied
//! snapshots are NOT operating-system or consent authority; no sockets here.
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WifiFacts {
    ieee80211: bool,
    native_medium: bool,
    native_physical_medium: bool,
    hardware: bool,
    connector: bool,
    up: bool,
    filter: bool,
    tunnel: bool,
    endpoint: bool,
    not_authenticated: bool,
    media_disconnected: bool,
    paused: bool,
    low_power: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinkSnapshot {
    luid: u64,
    index: u32,
    source: Ipv4Addr,
    prefix: u8,
    wifi: Option<WifiFacts>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RouteSnapshot {
    generation: u64,
    query_destination: Ipv4Addr,
    source: Ipv4Addr,
    luid: u64,
    index: u32,
    network: Ipv4Addr,
    prefix: u8,
    next_hop: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReceiverLink {
    generation: u64,
    link: LinkSnapshot,
    listen: SocketAddrV4,
    announce: SocketAddrV4,
}

impl WifiFacts {
    fn qualified(self) -> bool {
        self.ieee80211
            && self.native_medium
            && self.native_physical_medium
            && self.hardware
            && self.connector
            && self.up
            && !self.filter
            && !self.tunnel
            && !self.endpoint
            && !self.not_authenticated
            && !self.media_disconnected
            && !self.paused
            && !self.low_power
    }
}

// Callers validate the prefix before using these bounds.
fn subnet(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(ip) & mask;
    (network, network | !mask)
}

fn private_host(ip: Ipv4Addr, network: u32, broadcast: u32) -> bool {
    crate::nearby::is_private_link_peer(ip) && u32::from(ip) > network && u32::from(ip) < broadcast
}

fn qualified_link(link: LinkSnapshot) -> bool {
    if link.luid == 0
        || link.index == 0
        || !(16..=30).contains(&link.prefix)
        || !link.wifi.is_some_and(WifiFacts::qualified)
    {
        return false;
    }
    let (network, broadcast) = subnet(link.source, link.prefix);
    private_host(link.source, network, broadcast)
}

fn select_receiver_link(generation: u64, links: &[LinkSnapshot]) -> Option<ReceiverLink> {
    if generation == 0 {
        return None;
    }
    let mut qualifying = links.iter().copied().filter(|link| qualified_link(*link));
    let link = qualifying.next()?;
    if qualifying.next().is_some() {
        return None;
    }
    // A duplicate identity/address, even on a nonqualifying adapter, makes
    // this local endpoint ambiguous. The native snapshot must be complete.
    if links
        .iter()
        .filter(|row| row.luid == link.luid || row.index == link.index || row.source == link.source)
        .count()
        != 1
    {
        return None;
    }
    let (_, broadcast) = subnet(link.source, link.prefix);
    Some(ReceiverLink {
        generation,
        link,
        listen: SocketAddrV4::new(link.source, crate::nearby::NEARBY_TCP_PORT),
        announce: SocketAddrV4::new(Ipv4Addr::from(broadcast), crate::nearby::NEARBY_UDP_PORT),
    })
}

impl ReceiverLink {
    fn current(&self, generation: u64, links: &[LinkSnapshot]) -> bool {
        select_receiver_link(generation, links).as_ref() == Some(self)
    }

    fn on_link_route(&self, destination: Ipv4Addr, route: RouteSnapshot) -> bool {
        if route.generation != self.generation
            || route.query_destination != destination
            || route.source != self.link.source
            || route.luid != self.link.luid
            || route.index != self.link.index
            || !route.next_hop.is_unspecified()
            || !(self.link.prefix..=32).contains(&route.prefix)
        {
            return false;
        }
        let (network, _) = subnet(destination, route.prefix);
        u32::from(route.network) == network
    }

    fn permits_announcement(
        &self,
        generation: u64,
        links: &[LinkSnapshot],
        route: RouteSnapshot,
    ) -> bool {
        self.current(generation, links) && self.on_link_route(*self.announce.ip(), route)
    }

    // Policy only; a native adapter must independently prove accepted ingress
    // belongs to this interface before authentication or any transfer.
    fn permits_peer(
        &self,
        generation: u64,
        links: &[LinkSnapshot],
        local: SocketAddrV4,
        peer: SocketAddrV4,
        route: RouteSnapshot,
    ) -> bool {
        if !self.current(generation, links)
            || local != self.listen
            || peer.port() == 0
            || peer.ip() == local.ip()
        {
            return false;
        }
        let (network, broadcast) = subnet(self.link.source, self.link.prefix);
        private_host(*peer.ip(), network, broadcast) && self.on_link_route(*peer.ip(), route)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::nearby::{NEARBY_TCP_PORT, NEARBY_UDP_PORT};

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 8, 7);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 8, 9);
    const NETWORK: Ipv4Addr = Ipv4Addr::new(192, 168, 8, 0);
    const BROADCAST: Ipv4Addr = Ipv4Addr::new(192, 168, 8, 255);

    fn wifi() -> WifiFacts {
        WifiFacts {
            ieee80211: true,
            native_medium: true,
            native_physical_medium: true,
            hardware: true,
            connector: true,
            up: true,
            filter: false,
            tunnel: false,
            endpoint: false,
            not_authenticated: false,
            media_disconnected: false,
            paused: false,
            low_power: false,
        }
    }
    fn link() -> LinkSnapshot {
        LinkSnapshot {
            luid: 17,
            index: 9,
            source: LOCAL,
            prefix: 24,
            wifi: Some(wifi()),
        }
    }
    fn route(destination: Ipv4Addr) -> RouteSnapshot {
        RouteSnapshot {
            generation: 1,
            query_destination: destination,
            source: LOCAL,
            luid: 17,
            index: 9,
            network: NETWORK,
            prefix: 24,
            next_hop: Ipv4Addr::UNSPECIFIED,
        }
    }
    fn plan() -> ReceiverLink {
        select_receiver_link(1, &[link()]).expect("qualified isolated Wi-Fi")
    }

    #[test]
    fn windows_nearby_one_wifi_directed_broadcast_and_listener() {
        let p = plan();
        assert_eq!(p.listen, SocketAddrV4::new(LOCAL, NEARBY_TCP_PORT));
        assert_eq!(p.announce, SocketAddrV4::new(BROADCAST, NEARBY_UDP_PORT));
        assert!(p.permits_announcement(1, &[link()], route(BROADCAST)));
        let host_route = RouteSnapshot {
            network: BROADCAST,
            prefix: 32,
            ..route(BROADCAST)
        };
        assert!(p.permits_announcement(1, &[link()], host_route));
        assert!(p.permits_peer(
            1,
            &[link()],
            p.listen,
            SocketAddrV4::new(PEER, 50000),
            route(PEER)
        ));
    }

    #[test]
    fn windows_nearby_unknown_or_unqualified_link_refused() {
        for facts in [
            WifiFacts {
                ieee80211: false,
                ..wifi()
            },
            WifiFacts {
                native_medium: false,
                ..wifi()
            },
            WifiFacts {
                native_physical_medium: false,
                ..wifi()
            },
            WifiFacts {
                hardware: false,
                ..wifi()
            },
            WifiFacts {
                connector: false,
                ..wifi()
            },
            WifiFacts {
                up: false,
                ..wifi()
            },
            WifiFacts {
                filter: true,
                ..wifi()
            },
            WifiFacts {
                tunnel: true,
                ..wifi()
            },
            WifiFacts {
                endpoint: true,
                ..wifi()
            },
            WifiFacts {
                not_authenticated: true,
                ..wifi()
            },
            WifiFacts {
                media_disconnected: true,
                ..wifi()
            },
            WifiFacts {
                paused: true,
                ..wifi()
            },
            WifiFacts {
                low_power: true,
                ..wifi()
            },
        ] {
            assert!(
                select_receiver_link(
                    1,
                    &[LinkSnapshot {
                        wifi: Some(facts),
                        ..link()
                    }]
                )
                .is_none()
            );
        }
        assert!(
            select_receiver_link(
                1,
                &[LinkSnapshot {
                    wifi: None,
                    ..link()
                }]
            )
            .is_none()
        );
        assert!(select_receiver_link(0, &[link()]).is_none());
        assert!(select_receiver_link(1, &[LinkSnapshot { luid: 0, ..link() }]).is_none());
        assert!(select_receiver_link(1, &[LinkSnapshot { index: 0, ..link() }]).is_none());
    }

    #[test]
    fn windows_nearby_ambiguous_link_or_nonprivate_source_refused() {
        let other = LinkSnapshot {
            luid: 18,
            index: 10,
            source: PEER,
            ..link()
        };
        assert!(select_receiver_link(1, &[link(), other]).is_none());
        for conflict in [
            LinkSnapshot {
                wifi: None,
                ..link()
            },
            LinkSnapshot {
                luid: 18,
                index: 10,
                wifi: None,
                ..link()
            },
            LinkSnapshot {
                luid: 18,
                source: PEER,
                wifi: None,
                ..link()
            },
            LinkSnapshot {
                index: 10,
                source: PEER,
                wifi: None,
                ..link()
            },
        ] {
            assert!(select_receiver_link(1, &[link(), conflict]).is_none());
        }
        assert!(
            select_receiver_link(
                1,
                &[
                    link(),
                    LinkSnapshot {
                        wifi: None,
                        ..other
                    }
                ]
            )
            .is_some()
        );
        for source in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            NETWORK,
            BROADCAST,
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(100, 64, 1, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 1),
        ] {
            assert!(select_receiver_link(1, &[LinkSnapshot { source, ..link() }]).is_none());
        }
        for prefix in [0, 15, 31, 32, 33] {
            assert!(select_receiver_link(1, &[LinkSnapshot { prefix, ..link() }]).is_none());
        }
    }

    #[test]
    fn windows_nearby_route_must_be_exact_fresh_on_link_nondefault() {
        let p = plan();
        let r = route(BROADCAST);
        for bad in [
            RouteSnapshot { generation: 2, ..r },
            RouteSnapshot { luid: 18, ..r },
            RouteSnapshot { index: 10, ..r },
            RouteSnapshot { source: PEER, ..r },
            RouteSnapshot {
                query_destination: PEER,
                ..r
            },
            RouteSnapshot {
                prefix: 0,
                network: Ipv4Addr::UNSPECIFIED,
                ..r
            },
            RouteSnapshot {
                prefix: 16,
                network: Ipv4Addr::new(192, 168, 0, 0),
                ..r
            },
            RouteSnapshot { network: PEER, ..r },
            RouteSnapshot {
                network: Ipv4Addr::new(192, 168, 9, 0),
                ..r
            },
            RouteSnapshot {
                next_hop: PEER,
                ..r
            },
            RouteSnapshot { prefix: 33, ..r },
        ] {
            assert!(!p.permits_announcement(1, &[link()], bad));
        }
        assert!(!p.permits_announcement(2, &[link()], r));
        assert!(!p.permits_announcement(
            1,
            &[LinkSnapshot {
                index: 10,
                ..link()
            }],
            r
        ));
        assert!(!p.permits_announcement(1, &[], r));
    }

    #[test]
    fn windows_nearby_tcp_peer_exact_listener_and_private_host() {
        let p = plan();
        let local = p.listen;
        let peer = SocketAddrV4::new(PEER, 50000);
        assert!(!p.permits_peer(1, &[link()], SocketAddrV4::new(LOCAL, 1), peer, route(PEER)));
        assert!(!p.permits_peer(
            1,
            &[link()],
            SocketAddrV4::new(PEER, NEARBY_TCP_PORT),
            peer,
            route(PEER)
        ));
        for ip in [
            LOCAL,
            NETWORK,
            BROADCAST,
            Ipv4Addr::new(192, 168, 9, 7),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            assert!(!p.permits_peer(1, &[link()], local, SocketAddrV4::new(ip, 50000), route(ip)));
        }
        assert!(!p.permits_peer(1, &[link()], local, SocketAddrV4::new(PEER, 0), route(PEER)));
        assert!(!p.permits_peer(1, &[link()], local, peer, route(BROADCAST)));
        assert!(!p.permits_peer(2, &[link()], local, peer, route(PEER)));
        assert!(!p.permits_peer(
            1,
            &[LinkSnapshot {
                wifi: None,
                ..link()
            }],
            local,
            peer,
            route(PEER)
        ));
    }
}
