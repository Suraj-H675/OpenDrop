//! Read-only local route admission contract, test-only feature.
//! Ordinary synthetic tests call no native API, socket or network operation.
use std::net::Ipv4Addr;
use windows::Win32::{
    NetworkManagement::IpHelper::{
        MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    },
    Networking::WinSock::SOCKADDR_INET,
};

#[derive(Clone)]
struct RawSnapshot {
    interfaces: Vec<MIB_IF_ROW2>,
    addresses: Vec<MIB_UNICASTIPADDRESS_ROW>,
    ipv4_interfaces: Vec<MIB_IPINTERFACE_ROW>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RouteRequest {
    luid: u64,
    index: u32,
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

trait ProbeSource {
    fn snapshot(&mut self) -> Result<RawSnapshot, ()>;
    fn route(&mut self, request: RouteRequest) -> Result<(SOCKADDR_INET, MIB_IPFORWARD_ROW2), ()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Readiness {
    EligibleLocalLink,
    NoEligibleWifi,
    UnsafeSnapshot,
    QueryFailed,
}

#[derive(PartialEq, Eq)]
struct Normalized {
    links: Vec<super::LinkSnapshot>,
    ip_interfaces: Vec<(u64, u32, bool)>,
}

fn normalize_snapshot(raw: RawSnapshot) -> Option<Normalized> {
    use windows::Win32::Networking::WinSock::AF_INET;
    let links = super::normalize(&raw.interfaces, &raw.addresses)?;
    if raw.ipv4_interfaces.len() > super::MAX_INTERFACES {
        return None;
    }
    // normalize() has already checked IF table uniqueness. Keep every IPv4
    // IP-interface row, even disconnected/addressless non-Wi-Fi interfaces.
    let indexes: std::collections::BTreeMap<_, _> = raw
        .interfaces
        .iter()
        .map(|row| (row.InterfaceIndex, unsafe { row.InterfaceLuid.Value }))
        .collect();
    let mut ip_interfaces = Vec::with_capacity(raw.ipv4_interfaces.len());
    let mut seen = std::collections::BTreeSet::new();
    for row in raw.ipv4_interfaces {
        let luid = unsafe { row.InterfaceLuid.Value };
        let index = row.InterfaceIndex;
        if row.Family != AF_INET
            || luid == 0
            || index == 0
            || indexes.get(&index) != Some(&luid)
            || !seen.insert(index)
            || row.WeakHostReceive
            || row.WeakHostSend
            || row.ForwardingEnabled
        {
            return None;
        }
        ip_interfaces.push((luid, index, row.Connected));
    }
    if links.iter().any(|link| {
        !ip_interfaces
            .iter()
            .any(|&(luid, index, _)| luid == link.luid && index == link.index)
    }) {
        return None;
    }
    ip_interfaces.sort_unstable();
    Some(Normalized {
        links,
        ip_interfaces,
    })
}

fn probe(source: &mut impl ProbeSource) -> Readiness {
    // One advisory observation, not a reusable network or consent lease.
    const GENERATION: u64 = 1;
    let before = match source.snapshot() {
        Ok(raw) => match normalize_snapshot(raw) {
            Some(value) => value,
            None => return Readiness::UnsafeSnapshot,
        },
        Err(()) => return Readiness::QueryFailed,
    };
    let Some(plan) = crate::windows_nearby_policy::select_receiver_link(GENERATION, &before.links)
    else {
        return Readiness::NoEligibleWifi;
    };
    if !before
        .ip_interfaces
        .contains(&(plan.link.luid, plan.link.index, true))
    {
        return Readiness::UnsafeSnapshot;
    }
    let request = RouteRequest {
        luid: plan.link.luid,
        index: plan.link.index,
        source: *plan.listen.ip(),
        destination: *plan.announce.ip(),
    };
    let (best_source, raw_route) = match source.route(request) {
        Ok(result) => result,
        Err(()) => return Readiness::QueryFailed,
    };
    let after = match source.snapshot() {
        Ok(raw) => match normalize_snapshot(raw) {
            Some(value) => value,
            None => return Readiness::UnsafeSnapshot,
        },
        Err(()) => return Readiness::QueryFailed,
    };
    if before != after {
        return Readiness::UnsafeSnapshot;
    }
    let Some(route) =
        super::route_snapshot(GENERATION, request.destination, best_source, raw_route)
    else {
        return Readiness::UnsafeSnapshot;
    };
    if plan.permits_announcement(GENERATION, &after.links, route) {
        Readiness::EligibleLocalLink
    } else {
        Readiness::UnsafeSnapshot
    }
}

// The native implementation is compiled in this test-only feature, but no
// ordinary synthetic test invokes it. Actual observation needs a separately
// authorized entry point; there is no socket or packet I/O in this adapter.
#[allow(dead_code)]
mod ip_helper {
    use super::*;
    use std::{
        mem::{align_of, offset_of, size_of},
        ptr::NonNull,
    };
    use windows::Win32::{
        Foundation::WIN32_ERROR,
        NetworkManagement::{
            IpHelper::{
                FreeMibTable, GetBestRoute2, GetIfTable2, GetIpInterfaceTable,
                GetUnicastIpAddressTable, MIB_IF_TABLE2, MIB_IPINTERFACE_TABLE,
                MIB_UNICASTIPADDRESS_TABLE,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN},
    };

    struct MibTable<T>(NonNull<T>);
    impl<T> MibTable<T> {
        fn from_success(status: WIN32_ERROR, pointer: *mut T) -> Result<Self, ()> {
            // Only status NO_ERROR establishes ownership of an OS allocation.
            if status.0 != 0 {
                return Err(());
            }
            Ok(Self(NonNull::new(pointer).ok_or(())?))
        }

        // Safety contract: T is an IP Helper table whose first member is the
        // documented NumEntries u32 and whose Table contains that many R rows.
        // The allocating OS API provides no separate byte length. Use only its
        // successful returned allocation; check cap, arithmetic and alignment.
        unsafe fn copy_rows<R: Copy>(&self, offset: usize, cap: usize) -> Result<Vec<R>, ()> {
            let base = self.0.as_ptr();
            if (base as usize) % align_of::<T>() != 0 || offset < size_of::<u32>() {
                return Err(());
            }
            let count = unsafe { base.cast::<u32>().read() } as usize;
            let bytes = count.checked_mul(size_of::<R>()).ok_or(())?;
            if count > cap || offset.checked_add(bytes).ok_or(())? > isize::MAX as usize {
                return Err(());
            }
            if count == 0 {
                return Ok(Vec::new());
            }
            let rows = unsafe { base.cast::<u8>().add(offset).cast::<R>() };
            if (rows as usize) % align_of::<R>() != 0 {
                return Err(());
            }
            Ok(unsafe { std::slice::from_raw_parts(rows, count) }.to_vec())
        }
    }
    impl<T> Drop for MibTable<T> {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.as_ptr().cast()) };
        }
    }

    fn address(ip: Ipv4Addr) -> SOCKADDR_INET {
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

    struct IpHelperSource;
    impl ProbeSource for IpHelperSource {
        fn snapshot(&mut self) -> Result<RawSnapshot, ()> {
            let mut ifs = std::ptr::null_mut::<MIB_IF_TABLE2>();
            let interfaces = MibTable::from_success(unsafe { GetIfTable2(&mut ifs) }, ifs)?;
            let mut ips = std::ptr::null_mut::<MIB_UNICASTIPADDRESS_TABLE>();
            let addresses = MibTable::from_success(
                unsafe { GetUnicastIpAddressTable(AF_INET, &mut ips) },
                ips,
            )?;
            let mut ipifs = std::ptr::null_mut::<MIB_IPINTERFACE_TABLE>();
            let ip_interfaces =
                MibTable::from_success(unsafe { GetIpInterfaceTable(AF_INET, &mut ipifs) }, ipifs)?;
            const _: () = assert!(offset_of!(MIB_IF_TABLE2, NumEntries) == 0);
            const _: () = assert!(offset_of!(MIB_UNICASTIPADDRESS_TABLE, NumEntries) == 0);
            const _: () = assert!(offset_of!(MIB_IPINTERFACE_TABLE, NumEntries) == 0);
            Ok(RawSnapshot {
                interfaces: unsafe {
                    interfaces.copy_rows(
                        offset_of!(MIB_IF_TABLE2, Table),
                        super::super::MAX_INTERFACES,
                    )
                }?,
                addresses: unsafe {
                    addresses.copy_rows(
                        offset_of!(MIB_UNICASTIPADDRESS_TABLE, Table),
                        super::super::MAX_IPV4_ROWS,
                    )
                }?,
                ipv4_interfaces: unsafe {
                    ip_interfaces.copy_rows(
                        offset_of!(MIB_IPINTERFACE_TABLE, Table),
                        super::super::MAX_INTERFACES,
                    )
                }?,
            })
        }
        fn route(
            &mut self,
            request: RouteRequest,
        ) -> Result<(SOCKADDR_INET, MIB_IPFORWARD_ROW2), ()> {
            let luid = NET_LUID_LH {
                Value: request.luid,
            };
            let source = address(request.source);
            let destination = address(request.destination);
            let mut route = MIB_IPFORWARD_ROW2::default();
            let mut best_source = SOCKADDR_INET::default();
            let status = unsafe {
                GetBestRoute2(
                    Some(&luid),
                    request.index,
                    Some(&source),
                    &destination,
                    0,
                    &mut route,
                    &mut best_source,
                )
            };
            if status.0 != 0 {
                return Err(());
            }
            Ok((best_source, route))
        }
    }

    pub(super) fn local_readiness() -> Readiness {
        probe(&mut IpHelperSource)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows_nearby_policy::native_fixture::tests::{address, link, route, sockaddr};
    use std::collections::VecDeque;
    use windows::Win32::{
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6},
    };

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 2);
    const BROADCAST: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 255);
    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 17, 3);

    fn raw() -> RawSnapshot {
        RawSnapshot {
            interfaces: vec![link()],
            addresses: vec![address()],
            ipv4_interfaces: vec![MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceLuid: NET_LUID_LH { Value: 17 },
                InterfaceIndex: 9,
                Connected: true,
                ..Default::default()
            }],
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Call {
        Snapshot,
        Route(RouteRequest),
    }
    struct Fake {
        snapshots: VecDeque<Result<RawSnapshot, ()>>,
        route: Option<Result<(SOCKADDR_INET, MIB_IPFORWARD_ROW2), ()>>,
        calls: Vec<Call>,
    }
    impl ProbeSource for Fake {
        fn snapshot(&mut self) -> Result<RawSnapshot, ()> {
            self.calls.push(Call::Snapshot);
            self.snapshots.pop_front().expect("unexpected snapshot")
        }
        fn route(
            &mut self,
            request: RouteRequest,
        ) -> Result<(SOCKADDR_INET, MIB_IPFORWARD_ROW2), ()> {
            self.calls.push(Call::Route(request));
            self.route.take().expect("unexpected route query")
        }
    }
    fn fake(before: RawSnapshot, after: RawSnapshot) -> Fake {
        Fake {
            snapshots: [Ok(before), Ok(after)].into(),
            route: Some(Ok((sockaddr(LOCAL), route()))),
            calls: vec![],
        }
    }
    fn exact_request() -> RouteRequest {
        RouteRequest {
            luid: 17,
            index: 9,
            source: LOCAL,
            destination: BROADCAST,
        }
    }

    #[test]
    #[ignore = "deliberate local read-only network-state QA only"]
    fn local_readiness_advisory_only() {
        let report = super::ip_helper::local_readiness();
        println!("OPENDROP_LOCAL_READINESS={report:?}");
    }
    #[test]
    fn readiness_exact_before_route_after_and_no_address_output() {
        let mut source = fake(raw(), raw());
        assert_eq!(probe(&mut source), Readiness::EligibleLocalLink);
        assert_eq!(
            source.calls,
            [Call::Snapshot, Call::Route(exact_request()), Call::Snapshot]
        );
    }

    #[test]
    fn readiness_ineligible_or_unsafe_never_queries_route() {
        let mut unrelated = raw();
        unrelated.interfaces.push(MIB_IF_ROW2 {
            InterfaceIndex: 10,
            InterfaceLuid: NET_LUID_LH { Value: 18 },
            Type: 6,
            ..link()
        });
        unrelated.ipv4_interfaces.push(MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: 10,
            InterfaceLuid: NET_LUID_LH { Value: 18 },
            Connected: false,
            ..Default::default()
        });
        let mut source = fake(unrelated.clone(), unrelated.clone());
        assert_eq!(probe(&mut source), Readiness::EligibleLocalLink);
        unrelated.ipv4_interfaces[1].WeakHostReceive = true;
        let mut source = fake(unrelated, raw());
        assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
        assert_eq!(source.calls, [Call::Snapshot]);
        let mut no_wifi = raw();
        no_wifi.interfaces[0].Type = 6;
        let mut source = fake(no_wifi, raw());
        assert_eq!(probe(&mut source), Readiness::NoEligibleWifi);
        assert_eq!(source.calls, [Call::Snapshot]);
        for change in [0, 1, 2, 3, 4, 5, 6, 7] {
            let mut unsafe_raw = raw();
            match change {
                0 => unsafe_raw.ipv4_interfaces[0].WeakHostReceive = true,
                1 => unsafe_raw.ipv4_interfaces[0].WeakHostSend = true,
                2 => unsafe_raw.ipv4_interfaces[0].ForwardingEnabled = true,
                3 => unsafe_raw.ipv4_interfaces.clear(),
                4 => unsafe_raw
                    .ipv4_interfaces
                    .push(unsafe_raw.ipv4_interfaces[0]),
                5 => unsafe_raw.ipv4_interfaces[0].InterfaceIndex = 10,
                6 => unsafe_raw.ipv4_interfaces[0].Family = AF_INET6,
                7 => unsafe_raw.ipv4_interfaces[0].Connected = false,
                _ => unreachable!(),
            }
            let mut source = fake(unsafe_raw, raw());
            assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
            assert_eq!(source.calls, [Call::Snapshot]);
        }
    }

    #[test]
    fn readiness_changed_snapshot_or_route_witness_refuses() {
        let mut changed = raw();
        changed.addresses[0].Address = sockaddr(OTHER);
        let mut source = fake(raw(), changed);
        assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
        assert_eq!(
            source.calls,
            [Call::Snapshot, Call::Route(exact_request()), Call::Snapshot]
        );
        let mut weak = raw();
        weak.ipv4_interfaces[0].WeakHostReceive = true;
        let mut source = fake(raw(), weak);
        assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
        let mut source = fake(raw(), raw());
        source.route = Some(Ok((sockaddr(OTHER), route())));
        assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
        let mut source = fake(raw(), raw());
        let mut wrong = route();
        wrong.NextHop = sockaddr(OTHER);
        source.route = Some(Ok((sockaddr(LOCAL), wrong)));
        assert_eq!(probe(&mut source), Readiness::UnsafeSnapshot);
    }

    #[test]
    fn readiness_query_failure_never_retries_or_falls_back() {
        let mut source = fake(raw(), raw());
        source.snapshots = [Err(())].into();
        assert_eq!(probe(&mut source), Readiness::QueryFailed);
        assert_eq!(source.calls, [Call::Snapshot]);
        let mut source = fake(raw(), raw());
        source.route = Some(Err(()));
        assert_eq!(probe(&mut source), Readiness::QueryFailed);
        assert_eq!(source.calls, [Call::Snapshot, Call::Route(exact_request())]);
        let mut source = fake(raw(), raw());
        source.snapshots = [Ok(raw()), Err(())].into();
        assert_eq!(probe(&mut source), Readiness::QueryFailed);
        assert_eq!(
            source.calls,
            [Call::Snapshot, Call::Route(exact_request()), Call::Snapshot]
        );
    }
}
