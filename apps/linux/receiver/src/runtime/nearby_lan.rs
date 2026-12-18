//! Source-bound near-peer discovery and transport, with no IP/interface
//! questions for the normal Linux receiver journey. This uses the same
//! bounded LAN broadcast announcement pattern as LocalSend, but never
//! adopts an advertised device as trusted. A discovered peer must complete
//! original RPK TLS, owner SAS and exact-file consent.
//!
//! The narrow D-147 implementation supports one unique private physical
//! Ethernet/Wi-Fi link per foreground session. VPN, cellular, USB, virtual
//! interfaces, multiple ambiguous links and unsupported containers fail
//! closed rather than silently selecting the default route.
use super::reverse_tcp::{connect_exact_during_discovery, DirectWifiRoute};
use libc::{self, c_void, sockaddr_in, socklen_t};
use opendrop_core::guest::GuestDiscoveryWindow;
use opendrop_core::nearby::{
    AdvertisedRole, DiscoveryRejection, NearbyBeacon, NearbyCandidate, TcpDirection,
    NEARBY_TCP_PORT, NEARBY_UDP_PORT,
};
use opendrop_linux_receiver::storage::{
    NearbyDiscoveryExpiry, NearbyInboundObservation, NearbyLifecycleEnd, NearbyLifecycleReceipt,
};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SESSION_DISCOVERY_DEADLINE: Duration = Duration::from_secs(120);
const BEACON_INTERVAL: Duration = Duration::from_secs(2);

mod diagnostics;
#[cfg(test)]
use diagnostics::DIAGNOSTIC_COUNT_LIMIT;
use diagnostics::{
    diagnostic_error, LocalListenerLifetime, NearbyCounts, NearbyFailure, Observation,
};
pub(super) use diagnostics::{safe_ui_diagnostic, LocalListenerReceipt};

/// Typed terminal reason, independent of what a Qt window managed to show.
pub(super) fn lifecycle_end(error: &io::Error) -> NearbyLifecycleEnd {
    let Some(code) = diagnostics::failure_code(error) else {
        return NearbyLifecycleEnd::OtherFailure;
    };
    match code {
        NearbyFailure::NoPrivateLink | NearbyFailure::LinkChanged => {
            NearbyLifecycleEnd::LinkUnavailable
        }
        NearbyFailure::TcpListenerBind => NearbyLifecycleEnd::ListenerRefused,
        NearbyFailure::UdpSocketBind | NearbyFailure::UdpDeviceBind => {
            NearbyLifecycleEnd::DiscoverySetupRefused
        }
        NearbyFailure::UdpSend | NearbyFailure::UdpReceive | NearbyFailure::TooManyPackets => {
            NearbyLifecycleEnd::DiscoveryFailed
        }
        NearbyFailure::NoPackets => {
            NearbyLifecycleEnd::DiscoveryExpired(NearbyDiscoveryExpiry::NoPackets)
        }
        NearbyFailure::OnlyLocalSource => {
            NearbyLifecycleEnd::DiscoveryExpired(NearbyDiscoveryExpiry::OnlyLocalSource)
        }
        NearbyFailure::RejectedPackets => {
            NearbyLifecycleEnd::DiscoveryExpired(NearbyDiscoveryExpiry::RejectedPackets)
        }
        NearbyFailure::WrongRole => {
            NearbyLifecycleEnd::DiscoveryExpired(NearbyDiscoveryExpiry::WrongRole)
        }
        NearbyFailure::NoPermittedCandidate => {
            NearbyLifecycleEnd::DiscoveryExpired(NearbyDiscoveryExpiry::NoPermittedCandidate)
        }
        NearbyFailure::Cancelled => NearbyLifecycleEnd::VisibilityEnded,
        NearbyFailure::TcpAcceptDescriptorLimit => NearbyLifecycleEnd::InboundAcceptFailed,
        NearbyFailure::TcpConnect => NearbyLifecycleEnd::ReverseConnectFailed,
    }
}

pub(super) fn discovery_window_notice() -> String {
    diagnostics::owner_discovery_notice(SESSION_DISCOVERY_DEADLINE)
}

impl NearbyCounts {
    fn consider(
        &mut self,
        bytes: &[u8],
        source: Ipv4Addr,
        link: &LocalLink,
    ) -> Option<NearbyCandidate> {
        let candidate = match NearbyCandidate::from_packet(bytes, source, link.source, link.prefix)
        {
            Ok(candidate) => candidate,
            Err(DiscoveryRejection::WrongLogicalRole) => {
                self.record(source, link.source, Observation::WrongRole);
                return None;
            }
            Err(_) => {
                self.record(source, link.source, Observation::Rejected);
                return None;
            }
        };
        if candidate.receiver_tcp_direction() != Ok(TcpDirection::LocalConnects) {
            self.record(source, link.source, Observation::WrongRole);
            return None;
        }
        self.record(source, link.source, Observation::Permitted);
        Some(candidate)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct LocalLink {
    pub interface: String,
    pub source: Ipv4Addr,
    pub prefix: u8,
}

fn private(addr: Ipv4Addr) -> bool {
    opendrop_core::nearby::is_private_link_peer(addr)
}

pub(super) fn detect_one_physical_link() -> io::Result<LocalLink> {
    let mut interfaces = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut interfaces) } != 0 {
        return Err(io::Error::last_os_error());
    }
    struct Free(*mut libc::ifaddrs);
    impl Drop for Free {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) }
        }
    }
    let _free = Free(interfaces);
    let mut candidates = BTreeSet::new();
    let mut pointer = interfaces;
    while !pointer.is_null() {
        let current = unsafe { &*pointer };
        pointer = current.ifa_next;
        if current.ifa_addr.is_null()
            || current.ifa_netmask.is_null()
            || unsafe { (*current.ifa_addr).sa_family } != libc::AF_INET as u16
            || current.ifa_flags & (libc::IFF_UP | libc::IFF_BROADCAST) as u32
                != (libc::IFF_UP | libc::IFF_BROADCAST) as u32
            || current.ifa_flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) as u32 != 0
        {
            continue;
        }
        let name = unsafe { CStr::from_ptr(current.ifa_name) };
        let Ok(name) = name.to_str() else { continue };
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
            || name.len() >= libc::IFNAMSIZ
        {
            continue;
        }
        // Physical NIC, not a tun/tap/VPN/veth or USB tether fallback.
        // Sysfs source is kernel state, never an untrusted beacon field.
        let device = std::path::Path::new("/sys/class/net")
            .join(name)
            .join("device");
        if !device.exists() {
            continue;
        }
        let local = unsafe { &*(current.ifa_addr as *const sockaddr_in) };
        let netmask = unsafe { &*(current.ifa_netmask as *const sockaddr_in) };
        let source = Ipv4Addr::from(u32::from_be(local.sin_addr.s_addr));
        let mask = u32::from_be(netmask.sin_addr.s_addr);
        let prefix = mask.leading_ones() as u8;
        if !private(source) || !(16..=30).contains(&prefix) || mask != u32::MAX << (32 - prefix) {
            continue;
        }
        candidates.insert(LocalLink {
            interface: name.to_owned(),
            source,
            prefix,
        });
    }
    if candidates.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no unique private physical LAN interface; stop rather than use default route",
        ));
    }
    Ok(candidates.into_iter().next().expect("one checked"))
}

pub(super) fn bind_one_interface(socket: &UdpSocket, link: &LocalLink) -> io::Result<()> {
    let device = CString::new(link.interface.as_str())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid network interface"))?;
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            device.as_ptr().cast::<c_void>(),
            device.as_bytes_with_nul().len() as socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn directed_broadcast(link: &LocalLink) -> Ipv4Addr {
    let mask = u32::MAX << (32 - link.prefix);
    Ipv4Addr::from(u32::from(link.source) | !mask)
}

/// The beacon's UDP source is the peer's TCP destination. Keep a separate,
/// source-bound transmitter: the device-bound wildcard receiver still needs
/// to hear directed broadcast, but does not promise one outgoing source IP.
fn prepare_beacon_sender<S>(
    link: &LocalLink,
    stats: NearbyCounts,
    bind_source: impl FnOnce(SocketAddrV4) -> io::Result<S>,
    bind_device: impl FnOnce(&S, &LocalLink) -> io::Result<()>,
    enable_broadcast: impl FnOnce(&S) -> io::Result<()>,
) -> io::Result<S> {
    let source = SocketAddrV4::new(link.source, 0);
    let sender = bind_source(source)
        .map_err(|error| diagnostic_error(NearbyFailure::UdpSocketBind, stats, error.kind()))?;
    bind_device(&sender, link)
        .map_err(|error| diagnostic_error(NearbyFailure::UdpDeviceBind, stats, error.kind()))?;
    enable_broadcast(&sender)
        .map_err(|error| diagnostic_error(NearbyFailure::UdpSocketBind, stats, error.kind()))?;
    Ok(sender)
}

/// Foreground only: owner enables temporary Everyone before this runs. The
/// same *guest* protocol handler accepts either a normal incoming LAN TCP
/// connection or a connection Linux initiates to a phone hotspot listener.
/// A single physical session wins, and no automatic retry/replay occurs.
pub(super) fn wait_for_nearby_transfer(
    running: &AtomicBool,
    visibility: &GuestDiscoveryWindow,
    observe_listener: &dyn Fn(LocalListenerReceipt),
    evidence: Option<&mut NearbyLifecycleReceipt>,
) -> io::Result<TcpStream> {
    let live = || running.load(Ordering::Acquire) && visibility.is_open();
    require_discovery_live(&live, NearbyCounts::default())?;
    let link = detect_one_physical_link().map_err(|error| {
        diagnostic_error(
            NearbyFailure::NoPrivateLink,
            NearbyCounts::default(),
            error.kind(),
        )
    })?;
    wait_on_link(
        running,
        &live,
        link,
        LinkKind::ProductionPhysical,
        SESSION_DISCOVERY_DEADLINE,
        Some(observe_listener),
        evidence,
    )
}

#[derive(Clone, Copy)]
enum LinkKind {
    ProductionPhysical,
    // Compiled ONLY in debug builds with the explicitly enabled hosted
    // fixture feature. The production executable rejects that feature.
    #[cfg(all(feature = "hosted-guest-fixture", debug_assertions))]
    IsolatedCiVeth,
}

#[cfg(all(test, feature = "hosted-guest-fixture", debug_assertions))]
pub(super) fn wait_for_hosted_netns(
    running: &AtomicBool,
    link: LocalLink,
    deadline: Duration,
) -> io::Result<TcpStream> {
    validate_hosted_netns_link(&link)?;
    wait_on_link(
        running,
        &|| running.load(Ordering::Acquire),
        link,
        LinkKind::IsolatedCiVeth,
        deadline,
        None,
        None,
    )
}

#[cfg(all(test, feature = "hosted-guest-fixture", debug_assertions))]
pub(super) fn validate_hosted_netns_link(link: &LocalLink) -> io::Result<()> {
    // A test-only supplied local address does NOT supply a peer/candidate.
    // Verify that the declared veth actually exists, is up, and owns the
    // address and prefix in this network namespace. The production detector
    // never accepts this interface class.
    use std::process::Command;
    if !link.interface.starts_with("od148")
        || !private(link.source)
        || !(16..=30).contains(&link.prefix)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a D148 CI link",
        ));
    }
    let output = Command::new("ip")
        .args(["-o", "-4", "addr", "show", "dev", &link.interface])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hosted link absent",
        ));
    }
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "interface encoding"))?;
    if !text.contains(&format!("inet {}/{} ", link.source, link.prefix)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "wrong hosted interface address/prefix",
        ));
    }
    let link_info = Command::new("ip")
        .args(["-o", "link", "show", "dev", &link.interface])
        .output()?;
    let link_flags = String::from_utf8_lossy(&link_info.stdout);
    if !link_info.status.success()
        || !link_flags.contains(",UP,")
            && !link_flags.contains("<UP,")
            && !link_flags.contains(",UP>")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hosted link down",
        ));
    }
    Ok(())
}

fn require_discovery_live(live: &dyn Fn() -> bool, stats: NearbyCounts) -> io::Result<()> {
    if live() {
        return Ok(());
    }
    Err(diagnostic_error(
        NearbyFailure::Cancelled,
        stats,
        io::ErrorKind::Interrupted,
    ))
}

/// Descriptor exhaustion is local to this receiver, not evidence about a
/// peer or its route. Do not keep announcing a receiver that cannot accept.
fn check_tcp_accept<T>(
    result: io::Result<T>,
    live: &dyn Fn() -> bool,
    stats: NearbyCounts,
) -> io::Result<Option<T>> {
    match result {
        Ok(accepted) => Ok(Some(accepted)),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
            require_discovery_live(live, stats)?;
            Err(diagnostic_error(
                NearbyFailure::TcpAcceptDescriptorLimit,
                stats,
                error.kind(),
            ))
        }
        // Preserve previously tolerated empty polls, interrupts, aborted
        // peers, pending network errors and all other unknown accept errors.
        Err(_) => Ok(None),
    }
}

fn wait_on_link(
    running: &AtomicBool,
    live: &dyn Fn() -> bool,
    link: LocalLink,
    kind: LinkKind,
    deadline: Duration,
    mut observe_listener: Option<&dyn Fn(LocalListenerReceipt)>,
    mut evidence: Option<&mut NearbyLifecycleReceipt>,
) -> io::Result<TcpStream> {
    let mut stats = NearbyCounts::default();
    require_discovery_live(live, stats)?;
    let listener_address = SocketAddrV4::new(link.source, NEARBY_TCP_PORT);
    let tcp = TcpListener::bind(listener_address)
        .map_err(|e| diagnostic_error(NearbyFailure::TcpListenerBind, stats, e.kind()))?;
    tcp.set_nonblocking(true)
        .map_err(|e| diagnostic_error(NearbyFailure::TcpListenerBind, stats, e.kind()))?;
    // Locals drop in reverse declaration order: retire this witness before
    // its exact TCP listener. No UI or receipt can clone the socket.
    let listener_lifetime = observe_listener.is_some().then(LocalListenerLifetime::new);
    // UDP wildcard is *device-bound* using SO_BINDTODEVICE. In contrast,
    // TCP is never bound to a wildcard interface.
    require_discovery_live(live, stats)?;
    let udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, NEARBY_UDP_PORT))
        .map_err(|e| diagnostic_error(NearbyFailure::UdpSocketBind, stats, e.kind()))?;
    bind_one_interface(&udp, &link)
        .map_err(|e| diagnostic_error(NearbyFailure::UdpDeviceBind, stats, e.kind()))?;
    udp.set_read_timeout(Some(Duration::from_millis(80)))
        .map_err(|e| diagnostic_error(NearbyFailure::UdpSocketBind, stats, e.kind()))?;
    require_discovery_live(live, stats)?;
    let beacon_sender = prepare_beacon_sender(
        &link,
        stats,
        UdpSocket::bind,
        bind_one_interface,
        |sender| sender.set_broadcast(true),
    )?;
    let beacon = NearbyBeacon::fresh(AdvertisedRole::ReceiverTcpListener)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "OS CSPRNG for local discovery"))?
        .encode();
    let broadcast = SocketAddrV4::new(directed_broadcast(&link), NEARBY_UDP_PORT);
    let started = Instant::now();
    let mut next_announcement = Instant::now();
    let mut attempts = 0u32;
    while live() && started.elapsed() < deadline {
        // Recheck link and allow owner cancellation BEFORE any SYN or beacon.
        match kind {
            LinkKind::ProductionPhysical => {
                if detect_one_physical_link().map_or(true, |current| current != link) {
                    return Err(diagnostic_error(
                        NearbyFailure::LinkChanged,
                        stats,
                        io::ErrorKind::PermissionDenied,
                    ));
                }
            }
            #[cfg(all(feature = "hosted-guest-fixture", debug_assertions))]
            LinkKind::IsolatedCiVeth => validate_hosted_netns_link(&link)?,
        }
        if Instant::now() >= next_announcement {
            // A broadcast failure must not trigger a WAN or DNS fallback.
            require_discovery_live(live, stats)?;
            if let (Some(publish), Some(lifetime)) = (observe_listener.take(), &listener_lifetime) {
                if let Some(receipt) = lifetime.observe_bound(listener_address, tcp.local_addr()) {
                    if let Some(status) = evidence.as_deref_mut() {
                        status.listener_verified = true;
                    }
                    publish(receipt);
                }
            }
            let sent = beacon_sender
                .send_to(&beacon, broadcast)
                .map_err(|e| diagnostic_error(NearbyFailure::UdpSend, stats, e.kind()))?;
            if sent == beacon.len() {
                if let Some(status) = evidence.as_deref_mut() {
                    status.broadcast_submitted = true;
                }
            }
            next_announcement = Instant::now() + BEACON_INTERVAL;
        }
        require_discovery_live(live, stats)?;
        if let Some((socket, source)) = check_tcp_accept(tcp.accept(), live, stats)? {
            if let Some(status) = evidence.as_deref_mut() {
                status.inbound = NearbyInboundObservation::SocketAccepted;
            }
            if let SocketAddr::V4(v4) = source {
                let candidate =
                    NearbyCandidate::from_packet(&beacon, *v4.ip(), link.source, link.prefix);
                // For accepted TCP, the peer isn't claiming a beacon role;
                // same-link classification is the only permissible exposure
                // reduction, never a trust/authentication decision.
                if candidate.is_ok()
                    && socket.local_addr()?.ip() == std::net::IpAddr::V4(link.source)
                {
                    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                    require_discovery_live(live, stats)?;
                    if let Some(status) = evidence.as_deref_mut() {
                        status.inbound = NearbyInboundObservation::EligibleEndpoint;
                    }
                    return Ok(socket);
                }
            }
            // Reject unpermitted source before pre-TLS identity exposure.
            drop(socket);
        }
        let mut received = [0u8; 128];
        match udp.recv_from(&mut received) {
            Ok((count, SocketAddr::V4(source))) => {
                attempts += 1;
                if attempts > 2048 {
                    return Err(diagnostic_error(
                        NearbyFailure::TooManyPackets,
                        stats,
                        io::ErrorKind::PermissionDenied,
                    ));
                }
                let Some(candidate) = stats.consider(&received[..count], *source.ip(), &link)
                else {
                    continue;
                };
                // Actual TCP source bind / Wi-Fi interface and destination
                // validation are enforced again by the exact source-bound connector.
                let route = DirectWifiRoute {
                    interface: link.interface.clone(),
                    source: link.source,
                    peer: candidate.peer,
                };
                require_discovery_live(live, stats)?;
                NearbyCounts::bump(&mut stats.tcp_attempts);
                return connect_exact_during_discovery(
                    &route,
                    running,
                    match kind {
                        LinkKind::ProductionPhysical => false,
                        #[cfg(all(feature = "hosted-guest-fixture", debug_assertions))]
                        LinkKind::IsolatedCiVeth => true,
                    },
                    live,
                )
                .map_err(|e| {
                    diagnostic_error(
                        if !live() || e.kind() == io::ErrorKind::Interrupted {
                            NearbyFailure::Cancelled
                        } else {
                            NearbyFailure::TcpConnect
                        },
                        stats,
                        e.kind(),
                    )
                });
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(diagnostic_error(NearbyFailure::UdpReceive, stats, e.kind())),
        }
    }
    let class = stats.timeout_class(live());
    Err(diagnostic_error(
        class,
        stats,
        if class == NearbyFailure::Cancelled {
            io::ErrorKind::Interrupted
        } else {
            io::ErrorKind::TimedOut
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_terminal_categories_are_typed_not_guessed_from_error_text() {
        let stats = NearbyCounts::default();
        let typed = |reason| diagnostic_error(reason, stats, io::ErrorKind::Other);
        assert_eq!(
            lifecycle_end(&typed(NearbyFailure::TcpListenerBind)),
            NearbyLifecycleEnd::ListenerRefused
        );
        assert_eq!(
            lifecycle_end(&typed(NearbyFailure::UdpDeviceBind)),
            NearbyLifecycleEnd::DiscoverySetupRefused
        );
        for (reason, detail) in [
            (NearbyFailure::NoPackets, NearbyDiscoveryExpiry::NoPackets),
            (
                NearbyFailure::OnlyLocalSource,
                NearbyDiscoveryExpiry::OnlyLocalSource,
            ),
            (
                NearbyFailure::RejectedPackets,
                NearbyDiscoveryExpiry::RejectedPackets,
            ),
            (NearbyFailure::WrongRole, NearbyDiscoveryExpiry::WrongRole),
            (
                NearbyFailure::NoPermittedCandidate,
                NearbyDiscoveryExpiry::NoPermittedCandidate,
            ),
        ] {
            assert_eq!(
                lifecycle_end(&typed(reason)),
                NearbyLifecycleEnd::DiscoveryExpired(detail)
            );
        }
        assert_eq!(
            lifecycle_end(&typed(NearbyFailure::Cancelled)),
            NearbyLifecycleEnd::VisibilityEnded
        );
        assert_eq!(
            lifecycle_end(&typed(NearbyFailure::TcpAcceptDescriptorLimit)),
            NearbyLifecycleEnd::InboundAcceptFailed
        );
        assert_eq!(
            lifecycle_end(&io::Error::other("listener refused private details")),
            NearbyLifecycleEnd::OtherFailure
        );
    }

    #[test]
    fn discovery_revocation_fails_gate_without_stopping_receiver_window() {
        let running = AtomicBool::new(true);
        let visible = AtomicBool::new(true);
        let live = || running.load(Ordering::Acquire) && visible.load(Ordering::Acquire);
        assert!(require_discovery_live(&live, NearbyCounts::default()).is_ok());
        visible.store(false, Ordering::Release);
        assert_eq!(
            require_discovery_live(&live, NearbyCounts::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(running.load(Ordering::Acquire));
    }

    #[cfg(feature = "hosted-guest-fixture")]
    #[test]
    fn nearby_listener_receipt_never_publishes_for_replaced_owner_or_closed_listener() {
        let mut admission = opendrop_core::guest::GuestAdmission::new_closed();
        admission.open_for_hosted_guest_fixture();
        let original = admission.discovery_window().unwrap();
        let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), NEARBY_TCP_PORT);
        let slot = super::super::NearbyListenerReceiptSlot::default();
        let lifetime = LocalListenerLifetime::new();
        let receipt = || {
            lifetime
                .observe_bound(expected, Ok(expected.into()))
                .unwrap()
        };

        *slot.lock().unwrap() = Some((original.clone(), receipt()));
        let occupied = slot.lock().unwrap();
        assert!(super::super::take_nearby_listener_status(&admission, &slot).is_none());
        drop(occupied);
        assert!(super::super::take_nearby_listener_status(&admission, &slot)
            .unwrap()
            .contains("Phone reachability is not verified"));
        assert!(super::super::take_nearby_listener_status(&admission, &slot).is_none());

        *slot.lock().unwrap() = Some((original, receipt()));
        admission.revoke_from_owner();
        admission.open_for_hosted_guest_fixture();
        assert!(super::super::take_nearby_listener_status(&admission, &slot).is_none());

        *slot.lock().unwrap() = Some((admission.discovery_window().unwrap(), receipt()));
        drop(lifetime);
        assert!(super::super::take_nearby_listener_status(&admission, &slot).is_none());
    }

    #[test]
    fn beacon_sender_uses_selected_ipv4_not_another_address_on_the_device() {
        let link = LocalLink {
            interface: "fixture-wifi".into(),
            source: "10.34.80.134".parse().unwrap(),
            prefix: 24,
        };
        let alternate: Ipv4Addr = "10.34.80.170".parse().unwrap();
        let calls = std::cell::RefCell::new(Vec::new());
        // Inert route double: an unspecified bind could use another address
        // on this device; selecting the device alone would not prevent it.
        let tx: Ipv4Addr = prepare_beacon_sender(
            &link,
            NearbyCounts::default(),
            |source| {
                calls.borrow_mut().push("source");
                assert_eq!(source.port(), 0);
                Ok(if source.ip().is_unspecified() {
                    alternate
                } else {
                    *source.ip()
                })
            },
            |_, requested_link| {
                calls.borrow_mut().push("device");
                assert_eq!(requested_link, &link);
                Ok(())
            },
            |_| {
                calls.borrow_mut().push("broadcast");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(tx, link.source);
        assert_ne!(tx, alternate);
        assert_eq!(*calls.borrow(), ["source", "device", "broadcast"]);
        assert_eq!(
            directed_broadcast(&link),
            "10.34.80.255".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn beacon_sender_binding_failures_stop_before_announcement_and_release_ownership() {
        use std::cell::Cell;
        struct FakeSocket<'a>(&'a Cell<usize>);
        impl Drop for FakeSocket<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        let link = LocalLink {
            interface: "fixture-wifi".into(),
            source: "10.34.80.134".parse().unwrap(),
            prefix: 24,
        };
        for (fail, expected) in [
            (1, "UDP discovery socket bind failed"),
            (2, "UDP Wi-Fi device binding failed"),
            (3, "UDP discovery socket bind failed"),
            (4, ""), // success: ownership persists until the worker drops it
        ] {
            let step = Cell::new(0);
            let dropped = Cell::new(0);
            let check = |phase| {
                assert_eq!(step.replace(phase) + 1, phase);
                if phase == fail {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "not for UI",
                    ))
                } else {
                    Ok(())
                }
            };
            let sender = prepare_beacon_sender(
                &link,
                NearbyCounts::default(),
                |_| check(1).map(|()| FakeSocket(&dropped)),
                |_, _| check(2),
                |_| check(3),
            );
            if fail == 4 {
                assert_eq!(step.get(), 3);
                assert_eq!(dropped.get(), 0);
                drop(sender.unwrap());
                assert_eq!(dropped.get(), 1);
            } else {
                assert_eq!(step.get(), fail);
                assert_eq!(dropped.get(), usize::from(fail > 1));
                let error = sender.err().expect("no transmitter on failed setup");
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                let status = safe_ui_diagnostic(&error).unwrap();
                assert!(status.starts_with(&format!("Nearby: {expected} (")));
                assert!(!status.contains("not for UI"));
            }
        }
    }

    #[test]
    fn broadcast_derived_from_actual_link_prefix() {
        let link = LocalLink {
            interface: "portable-wifi".into(),
            source: "10.34.80.134".parse().unwrap(),
            prefix: 24,
        };
        assert_eq!(directed_broadcast(&link).to_string(), "10.34.80.255");
    }
    #[test]
    fn invalid_discovery_never_becomes_transport_authority() {
        let beacon = NearbyBeacon::fresh(AdvertisedRole::SenderTcpListener).unwrap();
        assert!(NearbyCandidate::from_packet(
            &beacon.encode(),
            "10.34.81.141".parse().unwrap(),
            "10.34.80.134".parse().unwrap(),
            24
        )
        .is_err());
    }
    #[test]
    fn no_permission_or_route_never_implicitly_uses_default_network() {
        let disallowed = LocalLink {
            interface: "no-such-network".into(),
            source: "192.168.1.2".parse().unwrap(),
            prefix: 24,
        };
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(bind_one_interface(&listener, &disallowed).is_err());
    }
    #[test]
    fn diagnostics_distinguish_no_packet_bad_packet_wrong_role_and_valid_sender() {
        let link = LocalLink {
            interface: "portable-wifi".into(),
            source: "10.34.80.134".parse().unwrap(),
            prefix: 24,
        };
        let peer = "10.34.80.141".parse().unwrap();
        let mut stats = NearbyCounts::default();
        assert_eq!(stats.timeout_class(true), NearbyFailure::NoPackets);
        assert_eq!(stats.timeout_class(false), NearbyFailure::Cancelled);
        assert!(stats.consider(b"broken", peer, &link).is_none());
        assert_eq!(stats.received, 1);
        assert_eq!(stats.rejected, 1);
        assert_eq!(stats.timeout_class(true), NearbyFailure::RejectedPackets);
        let receiver = NearbyBeacon::fresh(AdvertisedRole::ReceiverTcpListener)
            .unwrap()
            .encode();
        assert!(stats.consider(&receiver, peer, &link).is_none());
        assert_eq!(stats.wrong_role, 1);
        let sender = NearbyBeacon::fresh(AdvertisedRole::SenderTcpListener)
            .unwrap()
            .encode();
        assert!(stats
            .consider(&sender, "10.34.81.141".parse().unwrap(), &link)
            .is_none());
        assert_eq!(stats.rejected, 2);
        let candidate = stats.consider(&sender, peer, &link).unwrap();
        assert_eq!(
            candidate.receiver_tcp_direction(),
            Ok(TcpDirection::LocalConnects)
        );
        assert_eq!(stats.permitted, 1);
        assert_eq!(stats.received, 4);
    }

    #[test]
    fn local_source_traffic_is_not_reported_as_a_rejected_remote_sender() {
        let link = LocalLink {
            interface: "fixture-link".into(),
            source: "192.168.50.20".parse().unwrap(),
            prefix: 24,
        };
        let local_frame = NearbyBeacon::fresh(AdvertisedRole::ReceiverTcpListener)
            .unwrap()
            .encode();
        let mut counts = NearbyCounts::default();
        for _ in 0..2 {
            assert!(counts.consider(&local_frame, link.source, &link).is_none());
        }
        let error = diagnostic_error(counts.timeout_class(true), counts, io::ErrorKind::TimedOut);
        let status = safe_ui_diagnostic(&error).unwrap();
        assert!(status.contains("Only local-address traffic"), "{status}");
        assert!(status.contains("UDP seen 2, rejected 0"), "{status}");
        assert!(status.contains("TCP attempts 0"), "{status}");
    }

    #[test]
    fn diagnostic_counters_saturate_and_ui_never_shows_network_metadata() {
        let link = LocalLink {
            interface: "portable-wifi".into(),
            source: "192.168.44.6".parse().unwrap(),
            prefix: 24,
        };
        let mut stats = NearbyCounts::default();
        for _ in 0..1000 {
            assert!(stats
                .consider(b"noise", "192.168.44.1".parse().unwrap(), &link)
                .is_none());
        }
        assert_eq!(stats.received, DIAGNOSTIC_COUNT_LIMIT);
        assert_eq!(stats.rejected, DIAGNOSTIC_COUNT_LIMIT);
        let failure = diagnostic_error(
            NearbyFailure::RejectedPackets,
            stats,
            io::ErrorKind::InvalidData,
        );
        let safe = safe_ui_diagnostic(&failure).unwrap();
        assert!(safe.contains("UDP seen 64, rejected 64"));
        assert!(!safe.contains("192.168"));
        assert!(!safe.contains("portable-wifi"));
        assert!(safe_ui_diagnostic(&io::Error::other("peer 192.168.44.1")).is_none());
    }

    #[test]
    fn descriptor_exhaustion_is_a_local_accept_failure() {
        let stats = NearbyCounts::default();
        for errno in [libc::EMFILE, libc::ENFILE] {
            let original = io::Error::from_raw_os_error(errno);
            let original_kind = original.kind();
            let error = check_tcp_accept::<()>(Err(original), &|| true, stats).unwrap_err();
            assert_eq!(error.kind(), original_kind);
            assert_eq!(
                safe_ui_diagnostic(&error).as_deref(),
                Some("Nearby: Local TCP receiver could not accept a connection (no file descriptors available) (UDP seen 0, rejected 0, wrong role 0, candidates 0, TCP attempts 0, local-source 0)."),
            );
        }
    }

    #[test]
    fn revocation_still_wins_over_accept_descriptor_exhaustion() {
        let error = check_tcp_accept::<()>(
            Err(io::Error::from_raw_os_error(libc::EMFILE)),
            &|| false,
            NearbyCounts::default(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(safe_ui_diagnostic(&error)
            .unwrap()
            .contains("Discovery cancelled by foreground owner"));
    }

    #[test]
    fn accept_preserves_success_and_existing_tolerated_errors() {
        let stats = NearbyCounts::default();
        assert_eq!(check_tcp_accept(Ok(7), &|| true, stats).unwrap(), Some(7));
        // Linux may surface pending new-socket errors through accept itself.
        for errno in [
            libc::EAGAIN,
            libc::EINTR,
            libc::ECONNABORTED,
            libc::ENETDOWN,
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::ENONET,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENETUNREACH,
            libc::EPERM,
        ] {
            assert_eq!(
                check_tcp_accept::<()>(Err(io::Error::from_raw_os_error(errno)), &|| true, stats)
                    .unwrap(),
                None,
            );
        }
        assert_eq!(
            check_tcp_accept::<()>(Err(io::Error::other("untyped EMFILE")), &|| true, stats)
                .unwrap(),
            None,
        );
    }

    #[test]
    fn candidate_connect_error_preserves_failed_result_and_one_attempt() {
        let mut stats = NearbyCounts::default();
        stats.permitted = 1;
        NearbyCounts::bump(&mut stats.tcp_attempts);
        let failure = diagnostic_error(
            NearbyFailure::TcpConnect,
            stats,
            io::ErrorKind::ConnectionRefused,
        );
        assert_eq!(failure.kind(), io::ErrorKind::ConnectionRefused);
        let safe = safe_ui_diagnostic(&failure).unwrap();
        assert!(safe.contains("source-bound TCP connect failed"));
        assert!(safe.contains("candidates 1, TCP attempts 1"));
    }
}
