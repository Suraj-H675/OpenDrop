//! Bounded one-peer-at-a-time foreground integration. Legacy paired mTLS and
//! narrowly admitted guest-RPK TLS share ONE existing file-publication engine.
//! There is no background daemon, broadcast discovery implementation,
//! Android sender, automatic enrollment, or implicit trust upgrade.

use opendrop_core::authorization::{request_linux_qt_guest_offer_consent, AuthenticatedSession};
use opendrop_core::guest::{GuestAdmission, GuestDiscoveryWindow, LinuxGuestVisibilityAction};
use opendrop_core::guest_tls::LocalGuestIdentity;
use opendrop_core::identity::DeviceId;
use opendrop_core::journal::{FileOffer, Journal};
use opendrop_core::receiver::ReceiveState;
use opendrop_core::wire::{Control, Frame, WireRecoveryCredential};
use opendrop_linux_receiver::storage::{
    LinuxReceiverStorage, NearbyInboundObservation, NearbyLifecycleEnd, NearbyLifecycleReceipt,
};
use opendrop_linux_receiver::tls::load_provisioned_tls;
use opendrop_linux_receiver::{ForegroundLinuxReceiver, SessionCancellation};
use rustls::{ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

const HANDSHAKE_LIMIT: Duration = Duration::from_secs(8);
const OFFER_LIMIT: Duration = Duration::from_secs(5);
const CONSENT_LIMIT: Duration = Duration::from_secs(125);
const STREAM_LIMIT: Duration = Duration::from_secs(600);
const FRAME_LIMIT: Duration = Duration::from_secs(8);
const IO_TICK: Duration = Duration::from_millis(250);
const UI_EVENT_POLL: Duration = Duration::from_millis(35);
const MAX_TRANSFER_FRAMES: usize = 131_072;

type TlsTransport = StreamOwned<ServerConnection, TcpStream>;
#[cfg(all(test, feature = "hosted-guest-fixture", debug_assertions))]
mod d148_netns_fixture;
mod frame_deadline;
mod guest_runtime;
mod nearby_lan;
mod outgoing;
mod reverse_tcp;
use frame_deadline::FrameDeadlineReader;
use guest_runtime::{GuestConfig, GuestOfferRequest, GuestSasRequest};
use reverse_tcp::DirectWifiRoute;

extern "C" {
    fn opendrop_qt_foreground_start() -> i32;
    fn opendrop_qt_foreground_stop_requested() -> i32;
    fn opendrop_qt_foreground_poll();
    fn opendrop_qt_foreground_status(message: *const std::ffi::c_char);
    fn opendrop_qt_nearby_guest_idle(disclosure: *const std::ffi::c_char);
    fn opendrop_qt_foreground_shutdown();
    fn opendrop_qt_guest_visibility_available(available: i32);
}

const ONE_TIME_GUEST_DISCLOSURE: &[u8] =
    b"One-time verified guest: no trusted pairing or recovery after identity loss.\0";

fn display(message: &'static [u8]) {
    // Every caller supplies a hardcoded, NUL-terminated display string.
    // Untrusted peer names and filesystem paths never cross this ABI.
    debug_assert_eq!(message.last(), Some(&0));
    unsafe { opendrop_qt_foreground_status(message.as_ptr().cast()) };
}

fn display_nearby_diagnostic(message: &str) {
    // Nearby diagnostics contain only fixed categories and capped counters,
    // never packet bytes, owner data or untrusted strings. Qt copies text.
    if let Ok(safe) = std::ffi::CString::new(message) {
        unsafe { opendrop_qt_foreground_status(safe.as_ptr()) };
    }
}

struct QtForeground;
impl QtForeground {
    fn start() -> Result<Self, &'static str> {
        if unsafe { opendrop_qt_foreground_start() } != 1 {
            return Err("Unable to open the local desktop receiver.");
        }
        Ok(Self)
    }
    fn poll(&self) -> bool {
        unsafe { opendrop_qt_foreground_poll() };
        let stop_requested = unsafe { opendrop_qt_foreground_stop_requested() };
        stop_requested == 0
    }
    fn guest_available(&self, available: bool) {
        unsafe { opendrop_qt_guest_visibility_available(i32::from(available)) };
    }
    fn nearby_guest_idle(&self, disclosure: Option<&'static [u8]>) {
        let message = disclosure.map_or(std::ptr::null(), |text| text.as_ptr().cast());
        unsafe { opendrop_qt_nearby_guest_idle(message) };
    }
}
impl Drop for QtForeground {
    fn drop(&mut self) {
        unsafe { opendrop_qt_foreground_shutdown() };
    }
}

#[derive(Debug)]
struct Settings {
    listen: Option<SocketAddr>,
    reverse: Option<DirectWifiRoute>,
    nearby: bool,
    private_root: PathBuf,
    default_destination: PathBuf,
    tls_identity_root: Option<PathBuf>,
    guest: Option<GuestKeySettings>,
    kwallet_gpg: bool,
    guest_ephemeral_once: bool,
}

#[derive(Debug)]
struct GuestKeySettings {
    module: PathBuf,
    token_label: String,
    key_label: String,
    device_id: DeviceId,
}

impl Settings {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Self>, &'static str> {
        let mut arguments = args.into_iter();
        let mut listen = None;
        let mut nearby = None;
        let mut connect_guest = None;
        let mut source_iface = None;
        let mut source_ip = None;
        let mut private_root = None;
        let mut default_destination = None;
        let mut tls_identity_root = None;
        let mut guest_module = None;
        let mut guest_token_label = None;
        let mut guest_key_label = None;
        let mut guest_device_id = None;
        let mut kwallet_gpg = None;
        let mut guest_ephemeral_once = None;
        while let Some(key) = arguments.next() {
            if key == "--help" {
                return Ok(None);
            }
            let value = arguments.next().ok_or("Missing configuration value.")?;
            let field = match key.as_str() {
                "--listen" => &mut listen,
                "--nearby" => &mut nearby,
                "--connect-guest" => &mut connect_guest,
                "--source-iface" => &mut source_iface,
                "--source-ip" => &mut source_ip,
                "--private-root" => &mut private_root,
                "--destination" => &mut default_destination,
                "--tls-identity-root" => &mut tls_identity_root,
                "--guest-pkcs11-module" => &mut guest_module,
                "--guest-token-label" => &mut guest_token_label,
                "--guest-key-label" => &mut guest_key_label,
                "--guest-device-id" => &mut guest_device_id,
                "--guest-kwallet-gpg" => &mut kwallet_gpg,
                "--guest-ephemeral-once" => &mut guest_ephemeral_once,
                _ => return Err("Unknown receiver option."),
            };
            if field.replace(value).is_some() {
                return Err("Repeated receiver option.");
            }
        }
        let nearby = match nearby {
            Some(value) if value == "auto" => true,
            None => false,
            _ => return Err("Nearby transport selection must be automatic."),
        };
        if usize::from(listen.is_some())
            + usize::from(connect_guest.is_some())
            + usize::from(nearby)
            != 1
        {
            return Err("Choose EXACTLY ONE nearby, explicit listener or diagnostic connector.");
        }
        let listen = listen
            .map(|ip| {
                ip.parse::<SocketAddr>()
                    .map_err(|_| "Invalid numeric listening IP:port.")
            })
            .transpose()?;
        if listen.as_ref().is_some_and(|address| address.port() == 0) {
            return Err("A fixed nonzero listening port is required.");
        }
        let reverse = if let Some(connect) = connect_guest {
            let peer = connect
                .parse::<SocketAddrV4>()
                .map_err(|_| "Reverse peer must be a numeric private IPv4:port.")?;
            let source = source_ip
                .ok_or("Reverse TCP requires source IPv4.")?
                .parse::<Ipv4Addr>()
                .map_err(|_| "Invalid source IPv4.")?;
            let interface = source_iface.ok_or("Reverse TCP requires explicit Wi-Fi interface.")?;
            let route = DirectWifiRoute {
                interface,
                source,
                peer,
            };
            route
                .validate(false)
                .map_err(|_| "Reverse route/interface not safe or directly attached.")?;
            Some(route)
        } else {
            if source_ip.is_some() || source_iface.is_some() {
                return Err("Source interface applies only to reverse TCP.");
            }
            None
        };
        let private_root = PathBuf::from(private_root.ok_or("Missing private root.")?);
        let default_destination =
            PathBuf::from(default_destination.ok_or("Missing owner destination.")?);
        let provided_guest = [
            guest_module.is_some(),
            guest_token_label.is_some(),
            guest_key_label.is_some(),
            guest_device_id.is_some(),
        ];
        if provided_guest.iter().any(|provided| *provided)
            && !provided_guest.iter().all(|provided| *provided)
        {
            return Err("Guest hardware key configuration must be complete.");
        }
        let guest = if provided_guest.iter().all(|provided| *provided) {
            Some(GuestKeySettings {
                module: PathBuf::from(guest_module.ok_or("Missing hardware module.")?),
                token_label: guest_token_label.ok_or("Missing token label.")?,
                key_label: guest_key_label.ok_or("Missing signing key label.")?,
                device_id: DeviceId::parse(
                    &guest_device_id.ok_or("Missing guest installation ID.")?,
                )
                .map_err(|_| "Invalid canonical guest installation ID.")?,
            })
        } else {
            None
        };
        let kwallet_gpg = match kwallet_gpg {
            Some(choice) if choice == "explicit" => true,
            None => false,
            _ => return Err("KWallet6 GPG may only be selected explicitly."),
        };
        let guest_ephemeral_once = match guest_ephemeral_once {
            Some(value) if value == "explicit" => true,
            None => false,
            _ => return Err("One-time guest sharing requires explicit owner selection."),
        };
        if guest_ephemeral_once && (guest.is_some() || kwallet_gpg || tls_identity_root.is_some()) {
            return Err(
                "An expected trusted/protected identity must NEVER downgrade to one-time guest.",
            );
        }
        if kwallet_gpg && (guest.is_some() || tls_identity_root.is_some()) {
            return Err("Protected key profiles must never silently fall back or mix.");
        }
        if kwallet_gpg && !cfg!(feature = "kwallet-gpg") {
            return Err("Receiver was not built with reviewed KWallet6 GPG support.");
        }
        if guest.is_none() && tls_identity_root.is_none() && !kwallet_gpg && !guest_ephemeral_once {
            return Err(
                "No provisioned paired identity or explicitly selected protected guest key.",
            );
        }
        if (reverse.is_some() || nearby)
            && (!kwallet_gpg && guest.is_none() && !guest_ephemeral_once
                || tls_identity_root.is_some())
        {
            return Err(
                "Reverse TCP requires ONLY a protected guest identity, never legacy paired mode.",
            );
        }
        let tls_identity_root = tls_identity_root.map(PathBuf::from);
        if [&private_root, &default_destination]
            .iter()
            .any(|path| !path.is_absolute())
            || tls_identity_root
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || guest.as_ref().is_some_and(|key| !key.module.is_absolute())
        {
            return Err("Only absolute owner-controlled directories are allowed.");
        }
        if guest_ephemeral_once {
            // The app cannot deduce a missing/locked protected identity from
            // the absence of one particular journal filename. Require a
            // previously created but completely EMPTY isolated session root.
            // Any saved identity, journal, entry, or corrupted/unreadable
            // directory means STOP, never a silent D-135 downgrade.
            let mut entries = std::fs::read_dir(&private_root).map_err(|_| {
                "One-time guest requires an existing, readable, isolated private session root."
            })?;
            if entries.next().is_some() {
                return Err("One-time guest requires an empty isolated session root; existing identity or receipt state cannot be inherited.");
            }
        }
        Ok(Some(Self {
            listen,
            reverse,
            nearby,
            private_root,
            default_destination,
            tls_identity_root,
            guest,
            kwallet_gpg,
            guest_ephemeral_once,
        }))
    }
}

struct OwnerRequest {
    authenticated: AuthenticatedSession,
    offer: FileOffer,
    monitor: SyncSender<SessionCancellation>,
    result: SyncSender<Option<ForegroundLinuxReceiver>>,
}

enum UiEvent {
    Offer(OwnerRequest),
    GuestSas(GuestSasRequest),
    GuestOffer(GuestOfferRequest),
    Status(&'static [u8]),
    NearbyDiagnostic(String),
}

enum ForegroundEventPoll {
    Event(UiEvent),
    Timeout,
    WorkerFinished,
    OwnerStopped,
}

impl ForegroundEventPoll {
    fn closes_foreground(&self) -> bool {
        matches!(self, Self::OwnerStopped)
    }
}

struct WorkerEventReceiver {
    receiver: Option<Receiver<UiEvent>>,
}

impl WorkerEventReceiver {
    fn new(receiver: Receiver<UiEvent>) -> Self {
        Self {
            receiver: Some(receiver),
        }
    }

    fn is_finished(&self) -> bool {
        self.receiver.is_none()
    }

    fn poll(&mut self, owner_stop_requested: bool, running: &AtomicBool) -> ForegroundEventPoll {
        if owner_stop_requested {
            running.store(false, Ordering::Release);
            return ForegroundEventPoll::OwnerStopped;
        }
        let Some(receiver) = self.receiver.as_ref() else {
            return ForegroundEventPoll::WorkerFinished;
        };
        match receiver.recv_timeout(UI_EVENT_POLL) {
            Ok(event) => ForegroundEventPoll::Event(event),
            Err(mpsc::RecvTimeoutError::Timeout) => ForegroundEventPoll::Timeout,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.receiver.take();
                running.store(false, Ordering::Release);
                ForegroundEventPoll::WorkerFinished
            }
        }
    }
}

pub fn run() -> Result<(), &'static str> {
    let args = std::env::args_os()
        .skip(1)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| "Receiver arguments must be valid UTF-8.")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if args == ["--send"] {
        return outgoing::run();
    }
    if args == ["--provision-kwallet-gpg"] {
        #[cfg(feature = "kwallet-gpg")]
        {
            // This separate command never creates a network listener,
            // transfer journal, destination or private-key file. It may
            // prompt the owner through the real KDE native wallet.
            let _owner_ui = QtForeground::start()?;
            let device = crate::kwallet_gpg::provision_new_owner_identity().map_err(|_| {
                "Existing owner GPG wallet absent/unsafe/locked, or identity already provisioned."
            })?;
            println!(
                "OpenDrop protected software identity provisioned: {}",
                device.as_str()
            );
            return Ok(());
        }
        #[cfg(not(feature = "kwallet-gpg"))]
        return Err("KWallet6 GPG support not compiled; no provisioning attempted.");
    }
    let Some(settings) = Settings::parse(args)? else {
        println!(
            "OpenDrop Linux receiver (protected persistent or ONE-TIME verified guest mode)\n\
             (--nearby auto | --listen IP:port | --connect-guest PRIVATE_IPV4:port\n\
                --source-iface WIFI_IFACE --source-ip LOCAL_PRIVATE_IPV4)\n\
             --private-root ABS_PATH --destination ABS_PATH\n\
             [--tls-identity-root ABS_PATH]\n\
             [--guest-pkcs11-module ABS_PATH --guest-token-label LABEL\n\
              --guest-key-label LABEL --guest-device-id 32_HEX]\n\
             [--guest-kwallet-gpg explicit]\n\
             [--guest-ephemeral-once explicit]\n\
             Legacy paired mode requires an independently provisioned 0700 identity folder with\n\
             server-cert.der, server-key.pkcs8.der, paired-client-root.der.\n\
             Guest mode requires EITHER a strictly preprovisioned hardware token\n\
             OR an explicitly selected independently verified GPG-encrypted\n\
             persistent KDE KWallet6 software identity (no automatic fallback).\n\
             --send opens the local desktop one-time file picker, without receiving.\n\
             Separate --provision-kwallet-gpg is an OFFLINE owner-only action.\n\
             One-time mode generates a fresh RAM-only P256 key each launch,\n\
             offers NO permanent trust/autoaccept/postrestart receipt recovery.\n\
             Nearby mode selects actual private LAN or phone-hotspot transport\n\
             without exposing manual IP/interface configuration in the UI."
        );
        return Ok(());
    };
    // Load all private credentials BEFORE opening any socket. No fabricated
    // identity or client trust root is installed on missing configuration.
    let config = settings
        .tls_identity_root
        .as_ref()
        .map(|root| load_provisioned_tls(root))
        .transpose()
        .map_err(|_| "No valid provisioned TLS identity and client trust root. Not listening.")?;
    // KDE native wallet dialogs require the same foreground QApplication
    // thread that handles the user's real SAS and Offer buttons. Provision
    // credentials BEFORE opening any socket (including reverse TCP).
    let foreground = QtForeground::start()?;
    let guest = settings
        .guest
        .map(|key| {
            let signer = crate::guest_signer::open_preprovisioned(
                &key.module,
                &key.token_label,
                &key.key_label,
            )
            .map_err(|_| "Guest hardware token is absent, locked or unsafe. Not listening.")?;
            let identity = LocalGuestIdentity::from_platform_signer(key.device_id, signer)
                .map_err(|_| "Guest hardware P-256 identity failed signing-key verification.")?;
            Ok::<_, &'static str>(Arc::new(GuestConfig {
                identity: Arc::new(identity),
                admission: Arc::new(Mutex::new(GuestAdmission::new_closed())),
                live: Arc::new(Mutex::new(None)),
            }))
        })
        .transpose()?;
    #[cfg(feature = "kwallet-gpg")]
    let guest = if settings.kwallet_gpg {
        let (signer, device) = crate::kwallet_gpg::open_existing().map_err(|_| {
            "Protected KWallet6 GPG identity absent, locked or backend unsafe. Not listening."
        })?;
        let identity = LocalGuestIdentity::from_platform_signer(device, signer)
            .map_err(|_| "Persistent software P256 identity failed signing-key proof.")?;
        Some(Arc::new(GuestConfig {
            identity: Arc::new(identity),
            admission: Arc::new(Mutex::new(GuestAdmission::new_closed())),
            live: Arc::new(Mutex::new(None)),
        }))
    } else {
        guest
    };
    let guest = if settings.guest_ephemeral_once {
        let _ = opendrop_core::identity_profile::authorize_identity_profile(
            opendrop_core::identity_profile::IdentityProfile::OneTimeVerifiedGuest,
            opendrop_core::identity_profile::ExpectedProtectedIdentity::NewInstallationNoProtectedIdentity,
            true,
        ).map_err(|_| "One-time guest cannot inherit protected identity trust.")?;
        let identity = crate::ephemeral_guest::create_once()
            .map_err(|_| "OS random P256 one-time identity unavailable: nothing opened.")?;
        Some(Arc::new(GuestConfig {
            identity: Arc::new(identity),
            admission: Arc::new(Mutex::new(GuestAdmission::new_closed())),
            live: Arc::new(Mutex::new(None)),
        }))
    } else {
        guest
    };
    let record_nearby_status = settings.nearby && settings.guest_ephemeral_once;
    let storage = LinuxReceiverStorage::open_private_for_session(
        &settings.private_root,
        &settings.default_destination,
        record_nearby_status,
    )
    .map_err(|_| "Private staging or owner destination directory is unsafe.")?;
    let journal_path = settings.private_root.join("journal.sqlite");
    let mut journal = Journal::open(&journal_path)
        .map_err(|_| "The private receive journal could not be opened safely.")?;
    let recovery = storage
        .recover_before_listen(&journal)
        .map_err(|_| "Startup recovery could not inspect private stage state safely.")?;
    // Uncertain CommitIntent and unidentified inventory remain untouched.
    // Never auto-republish, fabricate a receipt or silently delete them.
    foreground.guest_available(guest.is_some());
    let disclosure = settings
        .guest_ephemeral_once
        .then_some(ONE_TIME_GUEST_DISCLOSURE);
    if let Some(disclosure) = disclosure {
        display(disclosure);
    }
    if settings.nearby && guest.is_some() {
        foreground.nearby_guest_idle(disclosure);
    }
    if recovery.preserved_unresolved_intent != 0
        || recovery.preserved_unverifiable_destination != 0
        || recovery.unidentified_private_entries != 0
    {
        display(b"Unresolved previous transfer: files were preserved for safe recovery.\0");
    }
    let listener = settings
        .listen
        .map(|address| {
            let listener = TcpListener::bind(address)
                .map_err(|_| "Could not bind the explicitly selected listening address.")?;
            listener
                .set_nonblocking(true)
                .map_err(|_| "Could not configure the foreground receiver socket.")?;
            Ok::<_, &'static str>(listener)
        })
        .transpose()?;
    let running = Arc::new(AtomicBool::new(true));
    let (events_tx, events_rx) = mpsc::sync_channel::<UiEvent>(4);
    let worker_live = running.clone();
    let worker_guest = guest.clone();
    let nearby_mode = settings.nearby;
    let nearby_listener_receipt = Arc::new(Mutex::new(None));
    let worker_listener_receipt = nearby_listener_receipt.clone();
    let worker = thread::spawn(move || {
        let mut nearby_status = record_nearby_status.then(NearbyLifecycleReceipt::default);
        match (listener, settings.reverse, nearby_mode) {
            (Some(listener), None, false) => accept_single_peer(
                listener,
                config,
                worker_guest,
                journal_path,
                events_tx,
                worker_live,
            ),
            (None, Some(route), false) => connect_one_foreground_guest(
                route,
                worker_guest,
                journal_path,
                events_tx,
                worker_live,
            ),
            (None, None, true) => serve_one_automatically_discovered_guest(
                worker_guest,
                journal_path,
                events_tx,
                worker_live,
                &worker_listener_receipt,
                nearby_status.as_mut(),
            ),
            _ => {}
        }
        nearby_status
    });
    let mut worker_events = WorkerEventReceiver::new(events_rx);
    let mut was_guest_visible = false;
    let mut terminal_nearby_result_visible = false;
    loop {
        let owner_stop_requested = !foreground.poll();
        if worker_events.is_finished() && !owner_stop_requested {
            thread::sleep(UI_EVENT_POLL);
            continue;
        }
        if !owner_stop_requested && !terminal_nearby_result_visible {
            if let Some(guest) = guest.as_ref() {
                let mut admission = guest
                    .admission
                    .lock()
                    .map_err(|_| "Guest admission policy unavailable.")?;
                match admission.poll_linux_qt_owner_action() {
                    Ok(LinuxGuestVisibilityAction::Revoked) | Err(_) => {
                        admission.revoke_from_owner();
                        if let Ok(slot) = guest.live.lock() {
                            if let Some(active) = slot.as_ref() {
                                active.store(false, Ordering::Release);
                            }
                        }
                    }
                    Ok(LinuxGuestVisibilityAction::None | LinuxGuestVisibilityAction::Opened) => {}
                }
                let visible = !admission.remaining_visibility().is_zero();
                if visible && !was_guest_visible {
                    if nearby_mode {
                        display_nearby_diagnostic(&nearby_lan::discovery_window_notice());
                    } else {
                        display(
                            b"Guest requests visible for ten minutes. Every file needs approval.\0",
                        );
                    }
                } else if !visible && was_guest_visible {
                    display(b"Guest visibility ended. New guest requests are blocked.\0");
                }
                was_guest_visible = visible;
                if nearby_mode && visible {
                    if let Some(status) =
                        take_nearby_listener_status(&admission, &nearby_listener_receipt)
                    {
                        display_nearby_diagnostic(status);
                    }
                }
            }
        }
        let event = worker_events.poll(owner_stop_requested, &running);
        if event.closes_foreground() {
            break;
        }
        match event {
            ForegroundEventPoll::Event(UiEvent::Status(text)) => display(text),
            ForegroundEventPoll::Event(UiEvent::NearbyDiagnostic(text)) => {
                terminal_nearby_result_visible = true;
                display_nearby_diagnostic(&text);
            }
            ForegroundEventPoll::Event(UiEvent::Offer(request)) => {
                owner_approval(request, &mut journal, &storage, &running);
            }
            ForegroundEventPoll::Event(UiEvent::GuestSas(request)) => {
                let _ = request
                    .result
                    .send(request.provisional.request_linux_qt_sas().ok());
            }
            ForegroundEventPoll::Event(UiEvent::GuestOffer(request)) => {
                guest_owner_approval(request, &mut journal, &storage);
            }
            ForegroundEventPoll::Timeout => {}
            ForegroundEventPoll::WorkerFinished => {
                if let Some(guest) = guest.as_ref() {
                    if let Ok(mut admission) = guest.admission.lock() {
                        admission.revoke_from_owner();
                    }
                }
                foreground.guest_available(false);
            }
            ForegroundEventPoll::OwnerStopped => {}
        }
    }
    running.store(false, Ordering::Release);
    if let Some(guest) = guest {
        if let Ok(mut admission) = guest.admission.lock() {
            admission.revoke_from_owner();
        }
    }
    // A worker delivering its last status through the bounded channel must
    // never deadlock shutdown when the owner deliberately closes this UI.
    drop(worker_events);
    let nearby_status = worker
        .join()
        .map_err(|_| "Receiver worker stopped unexpectedly.")?;
    if let Some(status) = nearby_status {
        // Optional receipt only: even a failed report (or unusable stderr)
        // cannot change the normal receiver shutdown result.
        let _ = storage.record_one_time_nearby_status(&status);
    }
    Ok(())
}

fn guest_owner_approval(
    request: GuestOfferRequest,
    journal: &mut Journal,
    storage: &LinuxReceiverStorage,
) {
    let result = request_linux_qt_guest_offer_consent(
        request.verified,
        request.offer,
        storage.owner_destination_display(),
        &request.active,
    )
    .and_then(|grant| {
        storage.observe_one_time_nearby_destination(grant.pinned_directory());
        ForegroundLinuxReceiver::after_guest_owner_approval(
            grant,
            journal,
            storage.clone(),
            request.active.clone(),
        )
    });
    let _ = request.result.send(result.ok());
}

fn owner_approval(
    request: OwnerRequest,
    journal: &mut Journal,
    storage: &LinuxReceiverStorage,
    running: &AtomicBool,
) {
    if !running.load(Ordering::Acquire) {
        let _ = request.result.send(None);
        return;
    }
    let Ok((mut receiver, prompt, cancellation)) = ForegroundLinuxReceiver::incoming_offer(
        request.authenticated,
        journal,
        request.offer,
        storage.clone(),
    ) else {
        display(b"Transfer declined: this device is not currently authorized.\0");
        let _ = request.result.send(None);
        return;
    };
    // Transfer transport-lifetime ownership to the I/O worker BEFORE the
    // modal blocks this GUI thread. A disconnected client invalidates it.
    if request.monitor.send(cancellation).is_err() {
        let _ = request.result.send(None);
        return;
    }
    display(b"Review the incoming file and select a trusted save folder.\0");
    if receiver.request_owner_qt_approval(journal, prompt).is_err() {
        display(b"Incoming file declined, expired or no longer available.\0");
        let _ = request.result.send(None);
        return;
    }
    if request.result.send(Some(receiver)).is_err() {
        display(b"Peer disconnected. Transfer was not started.\0");
    }
}

fn accept_single_peer(
    listener: TcpListener,
    config: Option<Arc<rustls::ServerConfig>>,
    guest: Option<Arc<GuestConfig>>,
    journal_path: PathBuf,
    ui: SyncSender<UiEvent>,
    running: Arc<AtomicBool>,
) {
    let _ = ui.send(UiEvent::Status(
        b"Waiting for a previously paired device.\0",
    ));
    while running.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((socket, _address)) => {
                // One worker and one session; there is no transfer parallelism
                // or per-client allocation outside the bounded TLS state.
                let outcome = guest_runtime::route_connection(
                    socket,
                    config.clone(),
                    guest.as_ref(),
                    &journal_path,
                    &ui,
                    &running,
                );
                if outcome.is_err() {
                    let _ = ui.try_send(UiEvent::Status(
                        b"Connection closed or transfer could not be completed safely.\0",
                    ));
                } else {
                    let _ = ui.try_send(UiEvent::Status(b"Ready for another paired device.\0"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => {
                let _ = ui.try_send(UiEvent::Status(
                    b"Receiver socket failed; stop and restart.\0",
                ));
                break;
            }
        }
    }
}

/// The owner first presses the native Qt Everyone button; THEN Linux
/// initiates exactly ONE physical TCP connection to the waiting Android AP.
/// The accepted stream is processed by the unchanged TLS SERVER /
/// FILE RECEIVER guest dispatcher. Reconnect for ODGR is a new deliberate
/// foreground invocation after the Android owner selects exact recovery.
fn connect_one_foreground_guest(
    route: DirectWifiRoute,
    guest: Option<Arc<GuestConfig>>,
    journal_path: PathBuf,
    ui: SyncSender<UiEvent>,
    running: Arc<AtomicBool>,
) {
    let Some(guest) = guest else {
        return;
    };
    let _ = ui.try_send(UiEvent::Status(
        b"Select Everyone on this Linux desktop only after Android is waiting.\0",
    ));
    let visibility = loop {
        if !running.load(Ordering::Acquire) {
            return;
        }
        if let Some(window) = guest
            .admission
            .lock()
            .ok()
            .and_then(|admission| admission.discovery_window())
        {
            break window;
        }
        thread::sleep(Duration::from_millis(80));
    };
    // Bind the explicit path to the same original owner visibility as Nearby.
    // Revocation/reopening cannot authorize this already-selected attempt.
    match reverse_tcp::connect_exact_during_discovery(&route, &running, false, &|| {
        visibility.is_open()
    }) {
        Ok(socket) => {
            let result = guest_runtime::route_nearby_connection(
                socket,
                &guest,
                &journal_path,
                &ui,
                &running,
                &visibility,
            );
            if result.is_err() {
                let _ = ui.try_send(UiEvent::Status(
                    b"Guest/recovery connection failed closed. No automatic retry.\0",
                ));
            } else {
                let _ = ui.try_send(UiEvent::Status(
                    b"One foreground guest/recovery connection finished.\0",
                ));
            }
        }
        Err(_) => {
            let _ = ui.try_send(UiEvent::Status(
                b"Direct Wi-Fi connector rejected source, route or Android listener.\0",
            ));
        }
    }
}

type NearbyListenerReceiptSlot =
    Mutex<Option<(GuestDiscoveryWindow, nearby_lan::LocalListenerReceipt)>>;

fn take_nearby_listener_status(
    admission: &GuestAdmission,
    slot: &NearbyListenerReceiptSlot,
) -> Option<&'static str> {
    let (window, receipt) = slot.try_lock().ok()?.take()?;
    receipt.owner_status(admission.owns_discovery_window(&window))
}

/// Normal-user local sharing. The owner opens temporary Everyone through the
/// existing native Qt UI; this starts exactly one private interface-scoped
/// discovery/transport session, not a background listener or a new protocol.
fn serve_one_automatically_discovered_guest(
    guest: Option<Arc<GuestConfig>>,
    journal_path: PathBuf,
    ui: SyncSender<UiEvent>,
    running: Arc<AtomicBool>,
    listener_receipt: &NearbyListenerReceiptSlot,
    mut nearby_status: Option<&mut NearbyLifecycleReceipt>,
) {
    let Some(guest) = guest else {
        return;
    };
    let visibility = loop {
        if !running.load(Ordering::Acquire) {
            return;
        }
        if let Some(window) = guest
            .admission
            .lock()
            .ok()
            .and_then(|admission| admission.discovery_window())
        {
            break window;
        }
        thread::sleep(Duration::from_millis(80));
    };
    if let Some(status) = nearby_status.as_deref_mut() {
        status.window_observed = true;
    }
    let observe_listener = |receipt| {
        // Receipt publication is best-effort and never waits on the UI.
        if let Ok(mut slot) = listener_receipt.try_lock() {
            *slot = Some((visibility.clone(), receipt));
        }
    };
    match nearby_lan::wait_for_nearby_transfer(
        &running,
        &visibility,
        &observe_listener,
        nearby_status.as_deref_mut(),
    ) {
        Ok(stream) => {
            if let Some(status) = nearby_status.as_deref_mut() {
                status.end = match status.inbound {
                    NearbyInboundObservation::EligibleEndpoint => {
                        NearbyLifecycleEnd::IncomingHandoff
                    }
                    _ => NearbyLifecycleEnd::ReverseHandoff,
                };
            }
            let outcome = guest_runtime::route_nearby_connection(
                stream,
                &guest,
                &journal_path,
                &ui,
                &running,
                &visibility,
            );
            let message = if outcome.is_ok() {
                "Nearby guest session ended. Never infer success without authenticated Complete."
            } else {
                "Nearby connection/transfer failed closed; no automatic file retry."
            };
            // This is terminal even if a visibility timer changes on the next
            // GUI tick. Preserve it until the owner deliberately closes.
            let _ = ui.send(UiEvent::NearbyDiagnostic(message.to_owned()));
        }
        Err(error) => {
            if let Some(status) = nearby_status {
                status.end = nearby_lan::lifecycle_end(&error);
            }
            if let Some(safe) = nearby_lan::safe_ui_diagnostic(&error) {
                let _ = ui.send(UiEvent::NearbyDiagnostic(safe));
            } else {
                let _ = ui.send(UiEvent::NearbyDiagnostic(
                    "Local discovery or private transport unavailable; no Internet fallback."
                        .to_owned(),
                ));
            }
        }
    }
}

fn serve_one(
    mut socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    journal_path: &Path,
    ui: &SyncSender<UiEvent>,
    running: &AtomicBool,
) -> Result<(), &'static str> {
    socket
        .set_read_timeout(Some(IO_TICK))
        .map_err(|_| "read timeout")?;
    socket
        .set_write_timeout(Some(IO_TICK))
        .map_err(|_| "write timeout")?;
    let mut connection = ServerConnection::new(config).map_err(|_| "TLS server")?;
    let handshake_started = Instant::now();
    while connection.is_handshaking() {
        if !running.load(Ordering::Acquire) || handshake_started.elapsed() >= HANDSHAKE_LIMIT {
            return Err("TLS handshake timeout");
        }
        match connection.complete_io(&mut socket) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(_) => return Err("TLS client certificate rejected"),
        }
    }
    if connection.alpn_protocol() != Some(b"opendrop-s1".as_slice()) {
        return Err("unexpected TLS application protocol");
    }
    // Test-only peer enrollment is not a production pairing mechanism.
    // A CA-valid but unpaired client is rejected even after handshake.
    let journal = Journal::open(journal_path).map_err(|_| "private journal")?;
    let authenticated = AuthenticatedSession::from_paired_tls_server(&connection, &journal)
        .map_err(|_| "unpaired or revoked client certificate")?;
    let mut tls = StreamOwned::new(connection, socket);
    let first = read_with_deadline(&mut tls, OFFER_LIMIT, running, None)?;
    match first {
        Frame::Control(Control::ReceiptQuery(offer)) => {
            if let Some(receipt) = authenticated
                .committed_receipt_for_offer(&journal, &offer)
                .map_err(|_| "unauthorized receipt query")?
            {
                Frame::Control(Control::Complete(receipt))
                    .write_to(&mut tls)
                    .map_err(|_| "complete receipt")?;
                tls.flush().map_err(|_| "write receipt")?;
            }
            return Ok(());
        }
        Frame::Control(Control::Offer(offer)) => {
            if authenticated.peer_fingerprint() != &offer.peer {
                return Err("peer identity mismatch");
            }
            let (result_tx, result_rx) = mpsc::sync_channel(1);
            let (monitor_tx, monitor_rx) = mpsc::sync_channel(1);
            ui.send(UiEvent::Offer(OwnerRequest {
                authenticated,
                offer,
                monitor: monitor_tx,
                result: result_tx,
            }))
            .map_err(|_| "local UI unavailable")?;
            let cancellation = monitor_rx
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| "local UI session unavailable")?;
            let waiting = Instant::now();
            let mut early_data = [0u8; 1];
            let receiver = loop {
                if !running.load(Ordering::Acquire) || waiting.elapsed() >= CONSENT_LIMIT {
                    return Err("approval expired");
                }
                match result_rx.try_recv() {
                    Ok(Some(receiver)) => break receiver,
                    Ok(None) => return Err("owner declined"),
                    Err(TryRecvError::Disconnected) => return Err("UI exited"),
                    Err(TryRecvError::Empty) => {}
                }
                // The peer must not send payload before Ready. Reading
                // catches TLS close_notify, EOF and unexpected early data;
                // dropping cancellation revokes any pending Qt grant.
                match tls.read(&mut early_data) {
                    Ok(0) => return Err("TLS session closed"),
                    Ok(_) => return Err("data before owner approval"),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) => {}
                    Err(_) => return Err("TLS session interrupted"),
                }
            };
            // This guard remains owned by the actual transport thread through
            // successful commit or any error. It revokes itself on Drop.
            return receive_verified_stream(tls, receiver, cancellation, journal, running, None);
        }
        _ => Err("only an Offer or exact ReceiptQuery is permitted"),
    }
}

fn read_with_deadline(
    tls: &mut TlsTransport,
    limit: Duration,
    running: &AtomicBool,
    session_active: Option<&AtomicBool>,
) -> Result<Frame, &'static str> {
    Frame::read_from(&mut FrameDeadlineReader {
        input: tls,
        started: Instant::now(),
        limit,
        running,
        session_active,
    })
    .map_err(|_| "invalid, truncated or timed-out wire frame")
}

fn receive_verified_stream(
    mut tls: TlsTransport,
    mut receiver: ForegroundLinuxReceiver,
    transport_owner: SessionCancellation,
    mut journal: Journal,
    running: &AtomicBool,
    guest_ready: Option<WireRecoveryCredential>,
) -> Result<(), &'static str> {
    receiver
        .start_staging()
        .map_err(|_| "cannot create private stage")?;
    let ready = match guest_ready {
        Some(token) => Control::GuestReady(receiver.pending_offer().id.clone(), token),
        None => Control::Ready(receiver.pending_offer().id.clone()),
    };
    Frame::Control(ready)
        .write_to(&mut tls)
        .map_err(|_| "send Ready")?;
    tls.flush().map_err(|_| "flush Ready")?;
    let started = Instant::now();
    for _ in 0..MAX_TRANSFER_FRAMES {
        if !running.load(Ordering::Acquire) || started.elapsed() >= STREAM_LIMIT {
            return Err("transfer timed out or owner closed receiver");
        }
        let frame = read_with_deadline(
            &mut tls,
            FRAME_LIMIT,
            running,
            Some(transport_owner.active_flag()),
        )?;
        receiver
            .receive_frame(frame)
            .map_err(|_| "transfer content rejected")?;
        match receiver.state() {
            ReceiveState::StreamVerified => {
                // Only after durable no-replace publication + independent
                // destination verification + committed receipt record.
                let complete = receiver
                    .commit_and_complete(&mut journal)
                    .map_err(|_| "publication outcome requires recovery")?;
                complete
                    .write_to(&mut tls)
                    .map_err(|_| "peer lost after local commit")?;
                tls.flush().map_err(|_| "peer lost after local commit")?;
                return Ok(());
            }
            ReceiveState::Cancelled | ReceiveState::Failed | ReceiveState::Declined => {
                return Err("transfer cancelled");
            }
            _ => {}
        }
    }
    Err("transfer frame count exceeded")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn args(rest: &[&str]) -> Result<Option<Settings>, &'static str> {
        Settings::parse(rest.iter().map(|value| (*value).to_owned()))
    }

    #[test]
    fn no_listener_without_explicit_complete_owner_configuration() {
        assert!(args(&[]).is_err());
        assert!(args(&["--listen", "0.0.0.0:0"]).is_err());
        assert!(args(&["--listen", "127.0.0.1:80", "--destination", "relative"]).is_err());
        assert!(args(&[
            "--listen",
            "127.0.0.1:43991",
            "--private-root",
            "/tmp/only-this-fixture",
            "--destination",
            "/tmp/owner-files",
            "--tls-identity-root",
            "/tmp/missing-provisioned-identity",
        ])
        .is_ok());
    }

    #[test]
    fn duplicate_or_non_numeric_listener_inputs_are_rejected() {
        assert!(args(&[
            "--listen",
            "127.0.0.1:1",
            "--listen",
            "127.0.0.1:2",
            "--private-root",
            "/a",
            "--destination",
            "/b",
            "--tls-identity-root",
            "/c",
        ])
        .is_err());
        assert!(args(&[
            "--listen",
            "untrusted.example.com:43991",
            "--private-root",
            "/a",
            "--destination",
            "/b",
            "--tls-identity-root",
            "/c",
        ])
        .is_err());
    }

    #[test]
    fn guest_mode_requires_all_provisioning_fields_and_never_infers_identity() {
        let base = [
            "--listen",
            "127.0.0.1:43991",
            "--private-root",
            "/some-owner-private-directory",
            "--destination",
            "/some-owner-destination-directory",
        ];
        assert!(args(&base).is_err());
        let mut partial = base.to_vec();
        partial.extend(["--guest-pkcs11-module", "/usr/lib/pkcs11/module.so"]);
        assert!(args(&partial).is_err());
        let test_device = "f".repeat(32);
        partial.extend([
            "--guest-token-label",
            "OpenDrop Token",
            "--guest-key-label",
            "OpenDrop Installation",
            "--guest-device-id",
            test_device.as_str(),
        ]);
        let configured = args(&partial).unwrap().unwrap();
        assert!(configured.tls_identity_root.is_none());
        assert_eq!(configured.guest.unwrap().device_id.as_str(), "f".repeat(32));
        let last = partial.len() - 1;
        partial[last] = "peer-provided-ID";
        assert!(args(&partial).is_err());
    }

    #[test]
    fn one_time_profile_is_explicit_and_refuses_existing_or_ambiguous_identity_state() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("one-time");
        let destination = dir.path().join("destination");
        std::fs::create_dir(&private).unwrap();
        std::fs::create_dir(&destination).unwrap();
        let private_text = private.to_str().unwrap();
        let destination_text = destination.to_str().unwrap();
        let base = [
            "--nearby",
            "auto",
            "--private-root",
            private_text,
            "--destination",
            destination_text,
        ];
        assert!(args(&base).is_err());
        let mut requested = base.to_vec();
        requested.extend(["--guest-ephemeral-once", "explicit"]);
        let profile = args(&requested).unwrap().unwrap();
        assert!(profile.guest_ephemeral_once && profile.nearby);
        assert!(profile.guest.is_none() && profile.tls_identity_root.is_none());
        let mut protected = requested.clone();
        protected.extend(["--tls-identity-root", "/owner/protected-identity"]);
        assert!(args(&protected).is_err());
        let mut hardware = requested.clone();
        hardware.extend(["--guest-pkcs11-module", "/usr/lib/pkcs11/verified.so"]);
        assert!(args(&hardware).is_err());
        let mut wallet = requested.clone();
        wallet.extend(["--guest-kwallet-gpg", "explicit"]);
        assert!(args(&wallet).is_err());
        let mut wrong_choice = base.to_vec();
        wrong_choice.extend(["--guest-ephemeral-once", "automatic"]);
        assert!(args(&wrong_choice).is_err());
        // An interrupted, locked or lost prior installation cannot be
        // interpreted as a new session just because journal.sqlite is gone.
        std::fs::write(private.join(".existing-protected-identity"), b"sentinel").unwrap();
        assert!(args(&requested).is_err());
        std::fs::remove_file(private.join(".existing-protected-identity")).unwrap();
        std::fs::write(private.join("journal.sqlite"), b"not-a-valid-db").unwrap();
        assert!(args(&requested).is_err());
    }

    #[test]
    fn stopped_frame_read_is_terminal_before_wire_dispatch() {
        let encoded = vec![1u8, 32, 0, 0, 0, 1, 0x7f];
        for (running, guest_active) in [(true, Some(false)), (false, Some(true)), (false, None)] {
            let running = AtomicBool::new(running);
            let guest_active = guest_active.map(AtomicBool::new);
            let mut source = Cursor::new(&encoded);
            let mut reader = FrameDeadlineReader {
                input: &mut source,
                started: Instant::now(),
                limit: FRAME_LIMIT,
                running: &running,
                session_active: guest_active.as_ref(),
            };
            // If this becomes Interrupted, read_exact inside Frame::read_from
            // would spin. Fail here before exercising that standard-library loop.
            assert_eq!(
                reader.read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
            assert!(
                matches!(Frame::read_from(&mut reader), Err(opendrop_core::Error::Io(ref e)) if e.kind() == io::ErrorKind::ConnectionAborted)
            );
            assert_eq!(source.position(), 0);
        }
        let running = AtomicBool::new(true);
        let mut source = Cursor::new(&encoded);
        let mut reader = FrameDeadlineReader {
            input: &mut source,
            started: Instant::now(),
            limit: FRAME_LIMIT,
            running: &running,
            session_active: None,
        };
        assert!(matches!(Frame::read_from(&mut reader), Ok(Frame::Data(data)) if data == [0x7f]));
    }

    #[test]
    fn full_ui_queue_still_delivers_terminal_discovery_status() {
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .send(UiEvent::Status(b"Initial nearby status.\0"))
            .unwrap();
        let worker = std::thread::spawn(move || {
            sender.send(UiEvent::NearbyDiagnostic(
                "Nearby: no UDP advertisements observed (UDP seen 0, rejected 0, wrong role 0, candidates 0, TCP attempts 0).".to_owned()
            )).unwrap();
        });
        let running = AtomicBool::new(true);
        let mut events = WorkerEventReceiver::new(receiver);
        assert!(matches!(
            events.poll(false, &running),
            ForegroundEventPoll::Event(UiEvent::Status(_))
        ));
        let mut delivered = false;
        for _ in 0..10 {
            match events.poll(false, &running) {
                ForegroundEventPoll::Event(UiEvent::NearbyDiagnostic(msg)) => {
                    assert!(msg.contains("UDP seen 0"));
                    delivered = true;
                    break;
                }
                ForegroundEventPoll::Timeout => continue,
                _ => panic!("unexpected event while waiting for terminal discovery status"),
            }
        }
        assert!(delivered, "terminal status must survive a full UI queue");
        worker.join().unwrap();
        assert!(matches!(
            events.poll(false, &running),
            ForegroundEventPoll::WorkerFinished
        ));
        assert!(!running.load(Ordering::Acquire));
        assert!(!events.poll(false, &running).closes_foreground());
    }

    #[test]
    fn worker_disconnect_preserves_final_diagnostic_and_finishes_once() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let diagnostic =
            "Nearby: timeout (UDP seen 3, rejected 1, wrong role 1, candidates 1, TCP attempts 1).";
        sender
            .send(UiEvent::NearbyDiagnostic(diagnostic.to_owned()))
            .unwrap();
        drop(sender);

        let running = AtomicBool::new(true);
        let mut events = WorkerEventReceiver::new(receiver);
        match events.poll(false, &running) {
            ForegroundEventPoll::Event(UiEvent::NearbyDiagnostic(message)) => {
                assert_eq!(message, diagnostic);
            }
            _ => panic!("the queued final diagnostic must be read before disconnection"),
        }
        assert!(running.load(Ordering::Acquire));
        assert!(!events.is_finished());

        let finished = events.poll(false, &running);
        assert!(!finished.closes_foreground());
        assert!(matches!(finished, ForegroundEventPoll::WorkerFinished));
        assert!(!running.load(Ordering::Acquire));
        assert!(events.is_finished());
        let still_finished = events.poll(false, &running);
        assert!(!still_finished.closes_foreground());
        assert!(matches!(
            still_finished,
            ForegroundEventPoll::WorkerFinished
        ));
        let owner_stop = events.poll(true, &running);
        assert!(owner_stop.closes_foreground());
        assert!(matches!(owner_stop, ForegroundEventPoll::OwnerStopped));
        assert!(!running.load(Ordering::Acquire));
    }
}
