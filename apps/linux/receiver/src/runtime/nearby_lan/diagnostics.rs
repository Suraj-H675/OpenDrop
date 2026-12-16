//! Owner-visible discovery feedback only. The counters never identify a peer or
//! decide whether any connection, trust decision or transfer may proceed.
use opendrop_linux_receiver::storage::NearbyLifecycleEnd;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// Permission opened, not an assertion that a listener is bound or a phone
/// can already reach it. Derive the stated search budget from the runtime.
pub(crate) fn owner_discovery_notice(search_limit: Duration) -> String {
    format!(
        "Guest requests allowed. Nearby mode looks for one connection for up to {} seconds. Every file needs approval.",
        search_limit.as_secs()
    )
}

/// Created after binding and dropped before the original listening socket.
/// The receipt retains the status bit, never the socket or its lifetime.
pub(crate) struct LocalListenerLifetime(Arc<AtomicBool>);

impl LocalListenerLifetime {
    pub(crate) fn new() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }

    pub(crate) fn observe_bound(
        &self,
        expected: SocketAddrV4,
        actual: io::Result<SocketAddr>,
    ) -> Option<LocalListenerReceipt> {
        if expected.ip().is_unspecified()
            || expected.port() == 0
            || actual.ok()? != SocketAddr::V4(expected)
        {
            return None;
        }
        Some(LocalListenerReceipt(self.0.clone()))
    }
}

impl Drop for LocalListenerLifetime {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Local observation only; no endpoint or peer data is retained.
pub(crate) struct LocalListenerReceipt(Arc<AtomicBool>);

impl LocalListenerReceipt {
    pub(crate) fn owner_status(&self, original_window_current: bool) -> Option<&'static str> {
        if !original_window_current || !self.0.load(Ordering::Acquire) {
            return None;
        }
        Some(
            "Linux’s local nearby TCP listener was open when checked. Phone reachability is not verified. Files still need approval.",
        )
    }
}

// All counters saturate: untrusted UDP cannot create unbounded logs or UI.
pub const DIAGNOSTIC_COUNT_LIMIT: u16 = 64;

pub enum Observation {
    Rejected,
    WrongRole,
    Permitted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NearbyCounts {
    pub received: u16,
    local_source: u16,
    pub rejected: u16,
    pub wrong_role: u16,
    pub permitted: u16,
    pub tcp_attempts: u16,
}
impl NearbyCounts {
    pub fn bump(value: &mut u16) {
        *value = value.saturating_add(1).min(DIAGNOSTIC_COUNT_LIMIT);
    }

    pub fn record(&mut self, source: Ipv4Addr, local: Ipv4Addr, observation: Observation) {
        Self::bump(&mut self.received);
        Self::bump(match observation {
            // The transport already rejected this address. It is not evidence
            // of a *remote* rejection, even if its datagram was malformed.
            Observation::Rejected if source == local => &mut self.local_source,
            Observation::Rejected => &mut self.rejected,
            Observation::WrongRole => &mut self.wrong_role,
            Observation::Permitted => &mut self.permitted,
        });
    }

    pub fn timeout_class(&self, owner_running: bool) -> NearbyFailure {
        if !owner_running {
            NearbyFailure::Cancelled
        } else if self.received == 0 {
            NearbyFailure::NoPackets
        } else if self.local_source > 0
            && self.rejected == 0
            && self.wrong_role == 0
            && self.permitted == 0
        {
            NearbyFailure::OnlyLocalSource
        } else if self.rejected > 0 {
            NearbyFailure::RejectedPackets
        } else if self.wrong_role > 0 {
            NearbyFailure::WrongRole
        } else {
            NearbyFailure::NoPermittedCandidate
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NearbyFailure {
    NoPrivateLink,
    TcpListenerBind,
    TcpAcceptDescriptorLimit,
    UdpSocketBind,
    UdpDeviceBind,
    UdpSend,
    UdpReceive,
    LinkChanged,
    TooManyPackets,
    NoPackets,
    OnlyLocalSource,
    RejectedPackets,
    WrongRole,
    NoPermittedCandidate,
    TcpConnect,
    Cancelled,
}
impl NearbyFailure {
    fn label(self) -> &'static str {
        match self {
            Self::NoPrivateLink => "No unique permitted physical private link",
            Self::TcpListenerBind => "TCP receiver socket bind failed",
            Self::TcpAcceptDescriptorLimit => {
                "Local TCP receiver could not accept a connection (no file descriptors available)"
            }
            Self::UdpSocketBind => "UDP discovery socket bind failed",
            Self::UdpDeviceBind => "UDP Wi-Fi device binding failed",
            Self::UdpSend => "UDP discovery announcement send failed",
            Self::UdpReceive => "UDP discovery receive failed",
            Self::LinkChanged => "Physical private link changed during discovery",
            Self::TooManyPackets => "Untrusted UDP packet limit reached",
            Self::NoPackets => "No UDP advertisements observed",
            Self::OnlyLocalSource => {
                "Only local-address traffic was observed; no remote advertisement was seen"
            }
            Self::RejectedPackets => "UDP advertisements received but rejected",
            Self::WrongRole => "UDP advertisements received with wrong sender role",
            Self::NoPermittedCandidate => "No permitted source-derived sender candidate",
            Self::TcpConnect => "Permitted discovery candidate but source-bound TCP connect failed",
            Self::Cancelled => "Discovery cancelled by foreground owner",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct NearbyDiagnosticError {
    code: NearbyFailure,
    counts: NearbyCounts,
}
impl std::fmt::Display for NearbyDiagnosticError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code.label())
    }
}
impl std::error::Error for NearbyDiagnosticError {}

pub fn diagnostic_error(
    code: NearbyFailure,
    counts: NearbyCounts,
    kind: io::ErrorKind,
) -> io::Error {
    io::Error::new(kind, NearbyDiagnosticError { code, counts })
}

/// Typed terminal reason, independent of what a Qt window managed to show.
pub fn lifecycle_end(error: &io::Error) -> NearbyLifecycleEnd {
    let Some(diagnostic) = error
        .get_ref()
        .and_then(|reason| reason.downcast_ref::<NearbyDiagnosticError>())
    else {
        return NearbyLifecycleEnd::OtherFailure;
    };
    match diagnostic.code {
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
        NearbyFailure::NoPackets
        | NearbyFailure::OnlyLocalSource
        | NearbyFailure::RejectedPackets
        | NearbyFailure::WrongRole
        | NearbyFailure::NoPermittedCandidate => NearbyLifecycleEnd::DiscoveryExpired,
        NearbyFailure::Cancelled => NearbyLifecycleEnd::VisibilityEnded,
        NearbyFailure::TcpAcceptDescriptorLimit => NearbyLifecycleEnd::InboundAcceptFailed,
        NearbyFailure::TcpConnect => NearbyLifecycleEnd::ReverseConnectFailed,
    }
}

/// Safe, capped local owner Qt status. This contains no network endpoint,
/// identity, file metadata or untrusted packet bytes.
pub fn safe_ui_diagnostic(error: &io::Error) -> Option<String> {
    let diagnostic = error.get_ref()?.downcast_ref::<NearbyDiagnosticError>()?;
    let c = diagnostic.counts;
    Some(format!(
        "Nearby: {} (UDP seen {}, rejected {}, wrong role {}, candidates {}, TCP attempts {}, local-source {}).",
        diagnostic.code.label(),
        c.received,
        c.rejected,
        c.wrong_role,
        c.permitted,
        c.tcp_attempts,
        c.local_source,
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
        assert_eq!(
            lifecycle_end(&typed(NearbyFailure::NoPackets)),
            NearbyLifecycleEnd::DiscoveryExpired
        );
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
    fn nearby_notice_uses_the_search_budget_without_claiming_a_listener() {
        assert_eq!(
            owner_discovery_notice(Duration::from_secs(120)),
            "Guest requests allowed. Nearby mode looks for one connection for up to 120 seconds. Every file needs approval."
        );
        assert!(owner_discovery_notice(Duration::from_secs(35)).contains("up to 35 seconds"));
    }

    #[test]
    fn local_listener_receipt_requires_exact_nonwildcard_endpoint_readback() {
        let origin = LocalListenerLifetime::new();
        let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43991);
        assert!(origin
            .observe_bound(expected, Ok(expected.into()))
            .is_some());
        for wrong in [
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 43991),
            SocketAddrV4::new(*expected.ip(), 43992),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 43991),
        ] {
            assert!(origin.observe_bound(expected, Ok(wrong.into())).is_none());
        }
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 43991);
        assert!(origin
            .observe_bound(wildcard, Ok(wildcard.into()))
            .is_none());
        assert!(origin
            .observe_bound(expected, Err(io::Error::other("unavailable")))
            .is_none());
    }

    #[test]
    fn local_listener_receipt_expires_and_never_claims_phone_reachability() {
        let origin = LocalListenerLifetime::new();
        let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43991);
        let receipt = origin.observe_bound(expected, Ok(expected.into())).unwrap();
        assert_eq!(
            receipt.owner_status(true),
            Some("Linux’s local nearby TCP listener was open when checked. Phone reachability is not verified. Files still need approval."),
        );
        assert_eq!(receipt.owner_status(false), None);
        drop(origin);
        let replacement = LocalListenerLifetime::new();
        assert!(replacement
            .observe_bound(expected, Ok(expected.into()))
            .is_some());
        assert_eq!(receipt.owner_status(true), None);
    }

    #[test]
    fn saturated_local_traffic_does_not_mask_remote_evidence_or_owner_stop() {
        let local = Ipv4Addr::new(192, 168, 50, 20);
        let peer = Ipv4Addr::new(192, 168, 50, 21);
        let mut counts = NearbyCounts::default();
        for _ in 0..100 {
            counts.record(local, local, Observation::Rejected);
        }
        assert_eq!(counts.timeout_class(true), NearbyFailure::OnlyLocalSource);
        let e = diagnostic_error(counts.timeout_class(true), counts, io::ErrorKind::TimedOut);
        let summary = safe_ui_diagnostic(&e).unwrap();
        assert!(summary.contains("Only local-address traffic"), "{summary}");
        assert!(summary.contains("UDP seen 64, rejected 0"), "{summary}");
        assert!(
            summary.contains("TCP attempts 0, local-source 64"),
            "{summary}"
        );

        // Local and total counters have already saturated; equality of those
        // counters must not hide a later observation from another address.
        for (event, reason) in [
            (Observation::Rejected, NearbyFailure::RejectedPackets),
            (Observation::WrongRole, NearbyFailure::WrongRole),
            (Observation::Permitted, NearbyFailure::NoPermittedCandidate),
        ] {
            let mut mixed = counts;
            mixed.record(peer, local, event);
            assert_eq!(mixed.timeout_class(true), reason);
            assert_eq!(mixed.timeout_class(false), NearbyFailure::Cancelled);
        }
    }
}
