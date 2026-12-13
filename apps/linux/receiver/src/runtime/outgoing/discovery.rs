//! Passive bounded observation: no packet or timeout can pick a recipient.
//! After an explicit row click require a new announcement on a newly bound
//! socket. Queued packets from the chooser cannot authorize a stale connect.
use super::super::{
    nearby_lan::{detect_one_physical_link, LocalLink},
    reverse_tcp::{bind_direct_index, connect_receipt_selected, connect_selected, DirectWifiRoute},
};
use opendrop_android_sender::linux_one_time::{AwakeEpoch, ReceiptConnectWindow};
use opendrop_core::nearby::{NearbyCandidate, TcpDirection, NEARBY_UDP_PORT};
use std::{
    collections::BTreeMap,
    ffi::CString,
    io,
    mem::size_of,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, TryRecvError},
    },
    time::{Duration, Instant},
};

const FRESH: Duration = Duration::from_secs(6);
const WINDOW: Duration = Duration::from_secs(120);
const TICK: Duration = Duration::from_millis(100);
const MAX_PACKETS: usize = 2048;
const MAX_PEERS: usize = 16;

fn refuse(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    details: LocalLink,
    index: u32,
}
impl Link {
    fn current() -> io::Result<Self> {
        let details = detect_one_physical_link()?;
        if !Path::new("/sys/class/net")
            .join(&details.interface)
            .join("wireless")
            .is_dir()
        {
            return Err(refuse(
                "A single supported private Wi-Fi connection is required.",
            ));
        }
        let name =
            CString::new(details.interface.as_str()).map_err(|_| refuse("Invalid interface."))?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(refuse("Wi-Fi link went away."));
        }
        Ok(Self { details, index })
    }
    fn check(&self) -> io::Result<()> {
        if Self::current()? != *self {
            return Err(refuse("Wi-Fi connection changed. Start again."));
        }
        Ok(())
    }
    fn observe(&self, bytes: &[u8], ip: Ipv4Addr) -> Option<NearbyCandidate> {
        let mask = u32::MAX << (32 - self.details.prefix);
        let host = u32::from(ip) & !mask;
        if host == 0 || host == !mask {
            return None;
        }
        let peer =
            NearbyCandidate::from_packet(bytes, ip, self.details.source, self.details.prefix)
                .ok()?;
        (peer.sender_tcp_direction() == Ok(TcpDirection::LocalConnects)).then_some(peer)
    }
    fn listener(&self) -> io::Result<UdpSocket> {
        self.check()?;
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // Ownership acquired before any fallible option/bind operation.
        let socket = unsafe { UdpSocket::from_raw_fd(raw) };
        bind_direct_index(socket.as_raw_fd(), self.index)?;
        let local = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: NEARBY_UDP_PORT.to_be(),
            sin_addr: libc::in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        if unsafe {
            libc::bind(
                raw,
                (&local as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        socket.set_read_timeout(Some(TICK))?;
        Ok(socket)
    }
}

struct Seen {
    peer: NearbyCandidate,
    id: usize,
    at: Instant,
}
#[derive(Default)]
struct Roster {
    peers: BTreeMap<SocketAddrV4, Seen>,
    next: usize,
}
impl Roster {
    fn expire(&mut self, now: Instant) {
        self.peers
            .retain(|_, p| now.saturating_duration_since(p.at) < FRESH);
    }
    fn record(&mut self, p: NearbyCandidate, now: Instant) -> io::Result<()> {
        self.expire(now);
        if self
            .peers
            .values()
            .any(|s| s.peer.peer != p.peer && s.peer.session_nonce == p.session_nonce)
        {
            return Err(refuse("Conflicting nearby sessions. Nothing was sent."));
        }
        if let Some(old) = self.peers.get_mut(&p.peer) {
            if old.peer != p {
                return Err(refuse(
                    "Receiver session changed. Choose again in a new scan.",
                ));
            }
            old.at = now;
        } else {
            if self.peers.len() >= MAX_PEERS {
                return Err(refuse("Too many nearby receivers. Nothing was sent."));
            }
            self.next += 1;
            self.peers.insert(
                p.peer,
                Seen {
                    peer: p,
                    id: self.next,
                    at: now,
                },
            );
        }
        Ok(())
    }
    fn rows(&self) -> Vec<(usize, String)> {
        self.peers
            .values()
            .map(|s| {
                (
                    s.id,
                    format!("Nearby receiver at {} (unverified)", s.peer.peer.ip()),
                )
            })
            .collect()
    }
    fn selected(&mut self, id: usize, now: Instant) -> io::Result<NearbyCandidate> {
        self.expire(now);
        self.peers
            .values()
            .find(|s| s.id == id)
            .map(|s| s.peer.clone())
            .ok_or_else(|| refuse("Selected receiver expired. Nothing was sent."))
    }
}

// Other fresh receivers are not substitutes. A reused address with a changed
// session, or the same session on a second address, invalidates the choice.
fn reconfirm(selected: &NearbyCandidate, current: &NearbyCandidate) -> io::Result<bool> {
    if current.peer == selected.peer || current.session_nonce == selected.session_nonce {
        if current != selected {
            return Err(refuse("Selected receiver changed. Nothing was sent."));
        }
        return Ok(true);
    }
    Ok(false)
}

fn packet(sock: &UdpSocket, link: &Link, count: &mut usize) -> io::Result<Option<NearbyCandidate>> {
    // Larger than exact ODNB length, so oversized/truncated input can't pass.
    let mut buf = [0u8; 256];
    match sock.recv_from(&mut buf) {
        Ok((n, SocketAddr::V4(src))) => {
            *count += 1;
            if *count > MAX_PACKETS {
                return Err(refuse("Too many discovery packets. Nothing was sent."));
            }
            Ok(link.observe(&buf[..n], *src.ip()))
        }
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Non-cloneable witness, created only after the original explicit choice
/// and real selected-peer connect. Does not contain a payload or a socket.
pub(super) struct SelectedReceiptRoute {
    link: Link,
    peer: NearbyCandidate,
}

struct FreshReceiptRoute<'a> {
    selected: &'a SelectedReceiptRoute,
    connect_by: Instant,
}

impl FreshReceiptRoute<'_> {
    /// Consume a verified route on at most one attempt. Revalidate both
    /// before the connector and after it returns, before receipt I/O.
    fn open_once<T>(
        self,
        current: impl Fn() -> io::Result<Link>,
        check_live: impl Fn(Instant) -> io::Result<()>,
        open: impl FnOnce(&DirectWifiRoute, u32, Instant) -> io::Result<T>,
    ) -> io::Result<T> {
        let validate = || {
            check_live(self.connect_by)?;
            if current()? != self.selected.link {
                return Err(refuse("Original Wi-Fi connection changed."));
            }
            check_live(self.connect_by)
        };
        validate()?;
        let link = &self.selected.link;
        let route = DirectWifiRoute {
            interface: link.details.interface.clone(),
            source: link.details.source,
            peer: self.selected.peer.peer,
        };
        let transport = open(&route, link.index, self.connect_by)?;
        validate()?;
        Ok(transport)
    }
}

impl SelectedReceiptRoute {
    fn exact_repeat(&self, link: &Link, new: &NearbyCandidate) -> io::Result<bool> {
        if link != &self.link {
            return Err(refuse("Original Wi-Fi connection changed."));
        }
        reconfirm(&self.peer, new)
    }

    fn qualify(
        &self,
        link: &Link,
        new: &NearbyCandidate,
        received_at: Instant,
    ) -> io::Result<Option<FreshReceiptRoute<'_>>> {
        Ok(self.exact_repeat(link, new)?.then_some(FreshReceiptRoute {
            selected: self,
            connect_by: received_at + FRESH,
        }))
    }

    pub(super) fn reconnect(
        self,
        active: &AtomicBool,
        awake: &AwakeEpoch,
        window: &ReceiptConnectWindow<'_>,
    ) -> io::Result<TcpStream> {
        let started = Instant::now();
        let end = started + window.remaining()?.min(FRESH);
        live(active, awake, end)?;
        // Reobserve the original exact recipient, on the original source
        // link. Do not reopen chooser, substitute a peer, or follow routes.
        let socket = self.link.listener()?;
        let mut count = 0;
        let fresh = loop {
            live(active, awake, end)?;
            window.remaining()?;
            let current = Link::current()?;
            if self.link != current {
                return Err(refuse("Original Wi-Fi connection changed."));
            }
            if let Some(peer) = packet(&socket, &self.link, &mut count)? {
                let received_at = Instant::now();
                live(active, awake, end)?;
                if let Some(exact) = self.qualify(&current, &peer, received_at)? {
                    break exact;
                }
            }
        };
        // Never keep a discovery socket during receipt I/O.
        drop(socket);
        fresh.open_once(
            Link::current,
            |by| {
                live(active, awake, by)?;
                window.remaining()?;
                Ok(())
            },
            |route, index, by| connect_receipt_selected(route, active, index, awake, window, by),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ChooseFailure {
    Stopped,
    NoSupportedLink,
    LinkChanged,
    ReceiverNotSelected,
    ReceiverNotVerified,
    DiscoveryUnavailable,
    PeerUnreachable,
}

impl ChooseFailure {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Stopped => "Sharing stopped before the file offer. No file was sent.",
            Self::NoSupportedLink => "OpenDrop couldn’t verify one supported private Wi-Fi link on this computer. Check its Wi-Fi and reopen Send. No file was sent.",
            Self::LinkChanged => "OpenDrop couldn’t verify that the original Wi-Fi link stayed available. Reopen Send to choose the receiver again. No file was sent.",
            Self::ReceiverNotSelected => "No receiver was selected in time. Keep the receiver open on the same private Wi-Fi, then reopen Send. No file was sent.",
            Self::ReceiverNotVerified => "OpenDrop couldn’t verify that the selected receiver was still nearby. Keep its receiving screen open and choose it again in a new share. No file was sent.",
            Self::DiscoveryUnavailable => "OpenDrop couldn’t use local discovery on this link. Check that both devices are on the same private Wi-Fi. No file was sent.",
            Self::PeerUnreachable => "The selected receiver showed up, but OpenDrop couldn’t connect. Check that its receiving screen is still open on the same private Wi-Fi. No file was sent.",
        }
    }
}

/// A read-only usability check before the first chooser or profile creation.
/// This is not a discovery result or authorization; the worker independently
/// checks the link again before owning a socket.
pub(super) fn validate_initial_link() -> Result<(), ChooseFailure> {
    Link::current()
        .map(|_| ())
        .map_err(|_| ChooseFailure::NoSupportedLink)
}

fn selection_deadline(
    evidence: io::Result<()>,
    expired: ChooseFailure,
) -> Result<(), ChooseFailure> {
    evidence.map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            expired
        } else {
            ChooseFailure::Stopped
        }
    })
}

pub(super) fn choose_and_connect(
    active: &AtomicBool,
    awake: &AwakeEpoch,
    choice: &Receiver<usize>,
    mut show: impl FnMut(Vec<(usize, String)>) -> io::Result<()>,
) -> Result<(TcpStream, SelectedReceiptRoute), ChooseFailure> {
    let end = Instant::now() + WINDOW;
    let before_choice =
        || selection_deadline(live(active, awake, end), ChooseFailure::ReceiverNotSelected);
    before_choice()?;
    let link = Link::current().map_err(|_| ChooseFailure::NoSupportedLink)?;
    before_choice()?;
    let socket = link
        .listener()
        .map_err(|_| ChooseFailure::DiscoveryUnavailable)?;
    let mut roster = Roster::default();
    let mut last = Vec::new();
    let mut count = 0;
    let selected = loop {
        before_choice()?;
        link.check().map_err(|_| ChooseFailure::LinkChanged)?;
        if let Some(p) =
            packet(&socket, &link, &mut count).map_err(|_| ChooseFailure::DiscoveryUnavailable)?
        {
            roster
                .record(p, Instant::now())
                .map_err(|_| ChooseFailure::DiscoveryUnavailable)?;
        }
        roster.expire(Instant::now());
        let rows = roster.rows();
        if rows != last {
            show(rows.clone()).map_err(|_| ChooseFailure::Stopped)?;
            last = rows;
        }
        match choice.try_recv() {
            Ok(id) => {
                break roster
                    .selected(id, Instant::now())
                    .map_err(|_| ChooseFailure::ReceiverNotVerified)?
            }
            Err(TryRecvError::Disconnected) => return Err(ChooseFailure::Stopped),
            Err(TryRecvError::Empty) => {}
        }
    };
    drop(socket);
    let confirm_by = end.min(Instant::now() + FRESH);
    let after_choice = || {
        selection_deadline(
            live(active, awake, confirm_by),
            ChooseFailure::ReceiverNotVerified,
        )
    };
    after_choice()?;
    let fresh = link
        .listener()
        .map_err(|_| ChooseFailure::DiscoveryUnavailable)?;
    loop {
        after_choice()?;
        link.check().map_err(|_| ChooseFailure::LinkChanged)?;
        if let Some(p) =
            packet(&fresh, &link, &mut count).map_err(|_| ChooseFailure::DiscoveryUnavailable)?
        {
            if reconfirm(&selected, &p).map_err(|_| ChooseFailure::ReceiverNotVerified)? {
                break;
            }
            roster
                .record(p, Instant::now())
                .map_err(|_| ChooseFailure::ReceiverNotVerified)?;
        }
    }
    after_choice()?;
    link.check().map_err(|_| ChooseFailure::LinkChanged)?;
    let route = DirectWifiRoute {
        interface: link.details.interface.clone(),
        source: link.details.source,
        peer: selected.peer,
    };
    let to_peer = || selection_deadline(live(active, awake, end), ChooseFailure::PeerUnreachable);
    let conn = match connect_selected(&route, active, link.index, awake) {
        Ok(conn) => conn,
        Err(_) => {
            to_peer()?;
            return Err(ChooseFailure::PeerUnreachable);
        }
    };
    to_peer()?;
    link.check().map_err(|_| ChooseFailure::LinkChanged)?;
    Ok((
        conn,
        SelectedReceiptRoute {
            link,
            peer: selected,
        },
    ))
}

fn live(active: &AtomicBool, awake: &AwakeEpoch, end: Instant) -> io::Result<()> {
    if !active.load(Ordering::Acquire) || !awake.is_current() {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Owner stopped."));
    }
    if Instant::now() >= end {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Receiver not found or no longer advertising.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use opendrop_core::nearby::{AdvertisedRole, NearbyBeacon};

    #[test]
    fn local_send_unavailable_deadlines_preserve_stage_without_reinterpreting_cancel() {
        for phase in [
            ChooseFailure::ReceiverNotSelected,
            ChooseFailure::ReceiverNotVerified,
            ChooseFailure::PeerUnreachable,
        ] {
            let io_result = |kind| Err(io::Error::new(kind, "untrusted IP or platform detail"));
            assert_eq!(
                selection_deadline(io_result(io::ErrorKind::TimedOut), phase),
                Err(phase)
            );
            assert_eq!(
                selection_deadline(io_result(io::ErrorKind::Interrupted), phase),
                Err(ChooseFailure::Stopped),
            );
            assert_eq!(selection_deadline(Ok(()), phase), Ok(()));
            assert!(phase.message().ends_with("No file was sent."));
            assert!(!phase.message().contains("untrusted"));
        }
        assert_ne!(
            ChooseFailure::NoSupportedLink.message(),
            ChooseFailure::ReceiverNotSelected.message()
        );
        assert_ne!(
            ChooseFailure::ReceiverNotSelected.message(),
            ChooseFailure::ReceiverNotVerified.message()
        );
        assert_ne!(
            ChooseFailure::ReceiverNotVerified.message(),
            ChooseFailure::PeerUnreachable.message()
        );
        assert!(ChooseFailure::NoSupportedLink
            .message()
            .contains("on this computer"));
        assert!(ChooseFailure::ReceiverNotSelected
            .message()
            .contains("same private Wi-Fi"));
    }

    fn link() -> Link {
        Link {
            details: LocalLink {
                source: "192.168.4.2".parse().unwrap(),
                prefix: 24,
                interface: "wireless-test".into(),
            },
            index: 3,
        }
    }
    fn beacon(n: u8) -> Vec<u8> {
        let mut b = NearbyBeacon::fresh(AdvertisedRole::ReceiverTcpListener)
            .unwrap()
            .encode();
        b[8..].fill(n);
        b.into()
    }
    fn candidate(ip: u8, n: u8) -> NearbyCandidate {
        link()
            .observe(&beacon(n), Ipv4Addr::new(192, 168, 4, ip))
            .unwrap()
    }
    #[test]
    fn receipt_route_never_replaces_the_source_link_or_recipient() {
        let link = link();
        let selected = candidate(7, 4);
        let route = SelectedReceiptRoute {
            link: link.clone(),
            peer: selected.clone(),
        };
        assert!(route.exact_repeat(&link, &selected).unwrap());
        assert!(!route.exact_repeat(&link, &candidate(8, 5)).unwrap());
        assert!(route.exact_repeat(&link, &candidate(8, 4)).is_err());
        assert!(route.exact_repeat(&link, &candidate(7, 5)).is_err());
        let mut alias = link.clone();
        alias.index += 1;
        assert!(route.exact_repeat(&alias, &selected).is_err());
        alias = link.clone();
        alias.details.source = "192.168.4.3".parse().unwrap();
        assert!(route.exact_repeat(&alias, &selected).is_err());
    }

    #[test]
    fn receipt_click_to_transport_is_bound_to_the_original_owner_route_and_deadlines() {
        use super::super::{wait_for_receipt_action, ReceiptAction};
        use std::cell::{Cell, RefCell};
        use std::sync::mpsc;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Case {
            NoClick,
            ExpiredClick,
            OwnerGoneAtClick,
            OwnerGoneAfterClick,
            OtherRecipient,
            ChangedSession,
            ChangedLinkBeforeObservation,
            ChangedLinkBeforeOpen,
            ExpiredAnnouncementBeforeOpen,
            OwnerGoneAfterOpen,
            LinkChangedAfterOpen,
            ExpiredAnnouncementAfterOpen,
            ExpiredReceiptAfterOpen,
            FailedOpen,
            Exact,
        }

        #[derive(Debug)]
        struct DisposableTransport<'a>(&'a Cell<bool>);
        impl Drop for DisposableTransport<'_> {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        for (case, expected_calls) in [
            (Case::NoClick, 0),
            (Case::ExpiredClick, 0),
            (Case::OwnerGoneAtClick, 0),
            (Case::OwnerGoneAfterClick, 0),
            (Case::OtherRecipient, 0),
            (Case::ChangedSession, 0),
            (Case::ChangedLinkBeforeObservation, 0),
            (Case::ChangedLinkBeforeOpen, 0),
            (Case::ExpiredAnnouncementBeforeOpen, 0),
            (Case::OwnerGoneAfterOpen, 1),
            (Case::LinkChangedAfterOpen, 1),
            (Case::ExpiredAnnouncementAfterOpen, 1),
            (Case::ExpiredReceiptAfterOpen, 1),
            (Case::FailedOpen, 1),
            (Case::Exact, 1),
        ] {
            let offered_at = Instant::now();
            let original = SelectedReceiptRoute {
                link: link(),
                peer: candidate(7, 4),
            };
            let now = Cell::new(offered_at);
            let receipt_until = Cell::new(offered_at + Duration::from_secs(30));
            let active = Cell::new(true);
            let calls = Cell::new(0);
            let dropped = Cell::new(false);
            let observed_link = RefCell::new(original.link.clone());
            let available = || {
                active
                    .get()
                    .then(|| receipt_until.get().checked_duration_since(now.get()))
                    .flatten()
            };
            let (command, listener) = mpsc::sync_channel(1);
            let visible = ReceiptAction {
                until: if case == Case::ExpiredClick {
                    offered_at
                } else {
                    receipt_until.get()
                },
                command,
            };
            let admitted = if case == Case::NoClick {
                drop(visible);
                false
            } else {
                visible.forward(|| case != Case::OwnerGoneAtClick)
            };
            if case == Case::OwnerGoneAfterClick {
                active.set(false);
            }
            let result = (|| {
                if !wait_for_receipt_action(&listener, available) {
                    return Err(refuse("No original live receipt command."));
                }
                assert!(admitted);
                assert!(!wait_for_receipt_action(&listener, available)); // no second command
                if case == Case::ChangedLinkBeforeObservation {
                    observed_link.borrow_mut().index += 1;
                }
                let beacon = match case {
                    Case::OtherRecipient => candidate(8, 5),
                    Case::ChangedSession => candidate(7, 5),
                    _ => original.peer.clone(),
                };
                let fresh = original
                    .qualify(&observed_link.borrow(), &beacon, now.get())?
                    .ok_or_else(|| refuse("Unrelated receipt announcement."))?;
                if case == Case::ChangedLinkBeforeOpen {
                    observed_link.borrow_mut().details.prefix -= 1;
                }
                if case == Case::ExpiredAnnouncementBeforeOpen {
                    now.set(offered_at + FRESH);
                }
                fresh.open_once(
                    || Ok(observed_link.borrow().clone()),
                    |by| {
                        if now.get() >= by || !available().is_some_and(|left| !left.is_zero()) {
                            Err(io::ErrorKind::TimedOut.into())
                        } else {
                            Ok(())
                        }
                    },
                    |route, index, by| {
                        calls.set(calls.get() + 1);
                        assert_eq!(index, original.link.index);
                        assert_eq!(route.interface, original.link.details.interface);
                        assert_eq!(route.source, original.link.details.source);
                        assert_eq!(route.peer, original.peer.peer);
                        assert_eq!(by, offered_at + FRESH);
                        match case {
                            Case::OwnerGoneAfterOpen => active.set(false),
                            Case::LinkChangedAfterOpen => observed_link.borrow_mut().index += 1,
                            Case::ExpiredAnnouncementAfterOpen => now.set(by),
                            Case::ExpiredReceiptAfterOpen => receipt_until.set(now.get()),
                            Case::FailedOpen => return Err(io::ErrorKind::ConnectionRefused.into()),
                            _ => {}
                        }
                        // No socket, transfer, receipt, device, or user approval.
                        // The fake result is observable only if the post-check passes.
                        Ok(DisposableTransport(&dropped))
                    },
                )
            })();
            assert_eq!(calls.get(), expected_calls, "{case:?}");
            assert_eq!(result.is_ok(), case == Case::Exact, "{case:?}");
            if matches!(
                case,
                Case::OwnerGoneAfterOpen
                    | Case::LinkChangedAfterOpen
                    | Case::ExpiredAnnouncementAfterOpen
                    | Case::ExpiredReceiptAfterOpen
            ) {
                assert!(dropped.get(), "{case:?} cannot reach receipt I/O");
            }
        }
    }

    #[test]
    fn only_direct_receiver_unicast_peers_have_rows() {
        let l = link();
        for a in [
            "192.168.4.0",
            "192.168.4.255",
            "192.168.4.2",
            "192.168.3.3",
            "8.8.8.8",
        ] {
            assert!(l.observe(&beacon(1), a.parse().unwrap()).is_none());
        }
        let mut bad = beacon(1);
        bad[5] = 2;
        assert!(l.observe(&bad, Ipv4Addr::new(192, 168, 4, 3)).is_none());
    }
    #[test]
    fn explicit_stable_row_not_first_and_no_stale_reselection() {
        let now = Instant::now();
        let mut list = Roster::default();
        list.record(candidate(20, 1), now).unwrap();
        list.record(candidate(15, 2), now).unwrap();
        assert_eq!(list.rows()[0].0, 2);
        assert_eq!(list.selected(1, now).unwrap(), candidate(20, 1));
        assert!(list.selected(0, now).is_err());
        assert!(list.selected(2, now + FRESH).is_err());
        list.record(candidate(15, 2), now + FRESH).unwrap();
        assert!(list.selected(2, now + FRESH).is_err());
    }
    #[test]
    fn only_repeat_of_the_exact_selected_observation_can_open_transport() {
        let chosen = candidate(25, 19);
        assert!(reconfirm(&chosen, &candidate(25, 19)).unwrap());
        assert!(!reconfirm(&chosen, &candidate(18, 11)).unwrap());
        assert!(reconfirm(&chosen, &candidate(25, 15)).is_err());
        assert!(reconfirm(&chosen, &candidate(18, 19)).is_err());
        let mut swapped = chosen.clone();
        swapped.link_source = "192.168.4.67".parse().unwrap();
        assert!(reconfirm(&chosen, &swapped).is_err());
        let mut changed_link = link();
        changed_link.index += 1;
        assert_ne!(link(), changed_link);
    }

    #[test]
    fn limits_conflicts_and_owner_stop_fail_closed() {
        let now = Instant::now();
        let mut list = Roster::default();
        for i in 10..26 {
            list.record(candidate(i, i), now).unwrap();
        }
        assert!(list.record(candidate(28, 28), now).is_err());
        assert!(list.record(candidate(22, 33), now).is_err());
        assert!(list.record(candidate(40, 20), now).is_err());
        let awake = AwakeEpoch::start().unwrap();
        assert!(live(&AtomicBool::new(false), &awake, now + WINDOW).is_err());
        assert!(live(&AtomicBool::new(true), &awake, now).is_err());
    }
}
