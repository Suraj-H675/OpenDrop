//! One explicitly selected local file, recipient and owner. This path does
//! not start the receiver, alter settings or open an existing key store.
mod discovery;
mod local;

use super::{display_nearby_diagnostic as status, QtForeground, UI_EVENT_POLL};
use opendrop_android_sender::{
    linux_one_time::{
        AwakeEpoch, ForegroundGuestOwner, LinuxAwaitPeer, LinuxPairing, OneTimeGuest,
        OneTimeOutcome, ReceiptOnly,
    },
    linux_source::SelectedSource,
    SendError,
};
use opendrop_core::identity_profile::ExpectedProtectedIdentity::NewInstallationNoProtectedIdentity;
use std::{
    ffi::{c_char, CStr, CString, OsStr},
    fs::File,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

extern "C" {
    fn opendrop_qt_outgoing_start() -> i32;
    fn opendrop_qt_outgoing_live() -> i32;
    fn opendrop_qt_outgoing_action() -> i32;
    fn opendrop_qt_outgoing_receipt(remaining_ms: i32) -> i32;
    fn opendrop_qt_outgoing_path(profile: i32, out: *mut c_char, len: usize) -> i32;
    fn opendrop_qt_outgoing_stage(choosing: i32);
    fn opendrop_qt_outgoing_clear_peers();
    fn opendrop_qt_outgoing_row(id: i32, label: *const c_char);
}
enum Event {
    Prepared(String, u64),
    Peers(Vec<(usize, String)>),
    Compare(Box<LinuxPairing>, mpsc::Sender<LinuxAwaitPeer>),
    Offering,
    ReceiptAvailable(ReceiptAction),
    Done(Outcome),
}
const CHECK_RECEIPT: i32 = -2;

struct ReceiptAction {
    until: Instant,
    command: mpsc::SyncSender<()>,
}

impl ReceiptAction {
    fn remaining_ms(&self) -> Option<i32> {
        let remaining = self.until.checked_duration_since(Instant::now())?;
        i32::try_from(remaining.as_millis())
            .ok()
            .filter(|ms| *ms > 0)
    }

    fn forward(self, live: impl FnOnce() -> bool) -> bool {
        self.remaining_ms().is_some() && live() && self.command.try_send(()).is_ok()
    }
}

fn wait_for_receipt_action(
    rx: &mpsc::Receiver<()>,
    mut remaining: impl FnMut() -> Option<Duration>,
) -> bool {
    loop {
        let Some(left) = remaining().filter(|left| !left.is_zero()) else {
            return false;
        };
        match rx.recv_timeout(left.min(UI_EVENT_POLL)) {
            Ok(()) => return remaining().is_some_and(|left| !left.is_zero()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
        }
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Delivered,
    Unknown,
    Declined,
    Failed(&'static str),
}
impl Outcome {
    fn message(&self) -> &'static str {
        match self {
        Self::Delivered => "Delivered. The receiver returned the authenticated receipt for this file.",
        Self::Unknown => "Delivery unknown. Do not resend. Check with the recipient before taking further action.",
            Self::Declined => "The recipient did not accept the offer. No file bytes were sent.",
        Self::Failed(msg) => msg,
    }
    }
}
fn send_result(sent: Result<OneTimeOutcome, SendError>) -> Outcome {
    match sent {
        Ok(OneTimeOutcome::Delivered(_receipt)) => Outcome::Delivered,
        // No file replay, no automatic receipt request, no durable signer.
        Ok(OneTimeOutcome::Uncertain(_)) | Err(SendError::UncertainCompletion) => Outcome::Unknown,
        Err(SendError::Rejected) => Outcome::Declined,
        // Be conservative after the receiver may have seen the offer.
        Err(_) => Outcome::Unknown,
    }
}

fn choose_path(profile: bool) -> Option<PathBuf> {
    let mut buf = [0 as c_char; 4097];
    if unsafe { opendrop_qt_outgoing_path(profile.into(), buf.as_mut_ptr(), buf.len()) } != 1 {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(
        unsafe { CStr::from_ptr(buf.as_ptr()) }.to_bytes(),
    )))
}

type Input = (OneTimeGuest, ForegroundGuestOwner, File, String);
fn ensure_pick_is_current(awake: &AwakeEpoch) -> Result<(), &'static str> {
    if awake.is_current() && unsafe { opendrop_qt_outgoing_live() } == 1 {
        Ok(())
    } else {
        Err("Your original desktop session stopped or slept. Nothing was sent.")
    }
}

fn after_local_link<T>(
    check_owner: impl Fn() -> Result<(), &'static str>,
    check_link: impl FnOnce() -> Result<(), discovery::ChooseFailure>,
    choose_inputs: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    check_owner()?;
    let local_link = check_link();
    check_owner()?;
    local_link.map_err(discovery::ChooseFailure::message)?;
    choose_inputs()
}

fn pick_inputs(awake: &AwakeEpoch) -> Result<Input, &'static str> {
    ensure_pick_is_current(awake)?;
    let path = choose_path(false).ok_or("No file selected. Nothing was sent.")?;
    ensure_pick_is_current(awake)?;
    let (file, name) = local::pin_source(&path).map_err(|_| "Select a regular file on a supported local filesystem, not a link, folder or remote location. Nothing was sent.")?;
    ensure_pick_is_current(awake)?;
    let path = choose_path(true).ok_or("No new one-time profile selected. Nothing was sent.")?;
    ensure_pick_is_current(awake)?;
    let root = local::fresh_profile(&path).map_err(|_| "Cannot create that new private profile. Choose an unused name inside a folder you own on a supported local filesystem. Existing profiles are never opened or replaced.")?;
    let (guest, owner) = OneTimeGuest::start_explicit_fresh(
        &root,
        NewInstallationNoProtectedIdentity,
        awake.clone(),
    )
    .map_err(|_| {
        "One-time profile could not be verified. No existing protected identity will be used."
    })?;
    Ok((guest, owner, file, name))
}

fn worker(
    guest: OneTimeGuest,
    file: File,
    name: String,
    active: &AtomicBool,
    awake: &AwakeEpoch,
    choice: mpsc::Receiver<usize>,
    queue: &mpsc::Sender<Event>,
) -> Outcome {
    if !awake.is_current() {
        return Outcome::Failed("Your original desktop session slept. Nothing was sent.");
    }
    let source = match SelectedSource::from_owner_selection(&file, &name, active) {
        Ok(s) => s,
        Err(_) => return Outcome::Failed("Could not prepare the file. It must be stable, readable and at most 64 MiB. Nothing was sent."),
    };
    drop(file);
    if queue
        .send(Event::Prepared(name, source.byte_count()))
        .is_err()
    {
        return Outcome::Failed("Sharing window closed.");
    }
    let (socket, receipt_route) =
        match discovery::choose_and_connect(active, awake, &choice, |rows| {
            queue
                .send(Event::Peers(rows))
                .map_err(|_| std::io::Error::other("owner stopped"))
        }) {
            Ok(s) => s,
            Err(failure) => return Outcome::Failed(failure.message()),
        };
    let Ok(pair) = guest.connect(socket) else {
        return Outcome::Failed("Secure connection could not be established. Nothing was sent.");
    };
    let (confirmed, pending) = mpsc::channel();
    if queue
        .send(Event::Compare(Box::new(pair), confirmed))
        .is_err()
    {
        return Outcome::Failed("Sharing window closed.");
    }
    let approved = loop {
        if !active.load(Ordering::Acquire) || !awake.is_current() {
            return Outcome::Failed("Sharing stopped before the offer.");
        }
        match pending.recv_timeout(UI_EVENT_POLL) {
            Ok(a) => break a,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Outcome::Failed("Codes were not confirmed. Nothing was sent.")
            }
        }
    };
    let Ok(session) = approved.wait_for_peer() else {
        return Outcome::Failed(
            "Both devices did not confirm the matching code. Nothing was sent.",
        );
    };
    if queue.send(Event::Offering).is_err() {
        return Outcome::Failed("Sharing window closed.");
    }
    match session.send_one(source) {
        Ok(OneTimeOutcome::Uncertain(query)) => {
            wait_for_receipt(query, receipt_route, active, awake, queue)
        }
        other => send_result(other),
    }
}

fn wait_for_receipt(
    query: ReceiptOnly,
    route: discovery::SelectedReceiptRoute,
    active: &AtomicBool,
    awake: &AwakeEpoch,
    queue: &mpsc::Sender<Event>,
) -> Outcome {
    let sampled = Instant::now();
    let Ok(left) = query.remaining() else {
        return Outcome::Unknown;
    };
    let (command, signal) = mpsc::sync_channel(1);
    if !active.load(Ordering::Acquire)
        || !awake.is_current()
        || queue
            .send(Event::ReceiptAvailable(ReceiptAction {
                until: sampled + left,
                command,
            }))
            .is_err()
    {
        return Outcome::Unknown;
    }
    if !wait_for_receipt_action(&signal, || {
        (active.load(Ordering::Acquire) && awake.is_current())
            .then(|| query.remaining().ok())
            .flatten()
    }) {
        return Outcome::Unknown;
    }
    match query.query_once(|window| route.reconnect(active, awake, window)) {
        Ok(_) => Outcome::Delivered,
        Err(_) => Outcome::Unknown,
    }
}

// Drop exactly the non-cloneable owner from the original session, whether
// the user cancels, the window closes, or the local desktop session is lost.
struct Sharing {
    owner: Option<ForegroundGuestOwner>,
    active: Arc<AtomicBool>,
}
impl Sharing {
    fn revoke(&mut self) {
        self.active.store(false, Ordering::Release);
        drop(self.owner.take());
    }
}
impl Drop for Sharing {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn keep_result(qt: &QtForeground, message: &str) {
    unsafe { opendrop_qt_outgoing_stage(0) };
    status(message);
    while qt.poll() {
        thread::sleep(UI_EVENT_POLL);
    }
}

// Once the worker has stopped, an already authenticated exact receipt remains
// evidence even if Cancel or foreground loss was noticed before its UI event.
// Never reinterpret an incomplete result or resurrect a closed window.
fn settle_result(
    result: Option<Outcome>,
    mut remaining: impl Iterator<Item = Event>,
) -> Option<Outcome> {
    if result == Some(Outcome::Unknown)
        && remaining.any(|event| matches!(event, Event::Done(Outcome::Delivered)))
    {
        return Some(Outcome::Delivered);
    }
    result
}

pub(super) fn run() -> Result<(), &'static str> {
    let awake = AwakeEpoch::start()
        .map_err(|_| "Could not verify that the original desktop session stays awake.")?;
    if unsafe { opendrop_qt_outgoing_start() } != 1 {
        return Err("Unable to open the local desktop sender.");
    }
    let qt = QtForeground;
    loop {
        if !qt.poll() {
            return Ok(());
        }
        if !awake.is_current() || unsafe { opendrop_qt_outgoing_live() } != 1 {
            keep_result(&qt, "Sending requires your active, unlocked Wayland or X11 desktop session. Nothing was sent.");
            return Ok(());
        }
        if unsafe { opendrop_qt_outgoing_action() } == -1 {
            break;
        }
        thread::sleep(UI_EVENT_POLL);
    }
    let (guest, owner, file, name) = match after_local_link(
        || ensure_pick_is_current(&awake),
        discovery::validate_initial_link,
        || pick_inputs(&awake),
    ) {
        Ok(i) => i,
        Err(message) => {
            keep_result(&qt, message);
            return Ok(());
        }
    };
    let mut sharing = Sharing {
        owner: Some(owner),
        active: Arc::new(AtomicBool::new(true)),
    };
    let active = sharing.active.clone();
    let worker_awake = awake.clone();
    let (queue, events) = mpsc::channel();
    let (choices, choice) = mpsc::channel();
    status("Preparing a private snapshot of your chosen file…");
    unsafe { opendrop_qt_outgoing_stage(1) };
    let job = thread::Builder::new()
        .name("opendrop-foreground-send".into())
        .spawn(move || {
            let result = worker(guest, file, name, &active, &worker_awake, choice, &queue);
            let _ = queue.send(Event::Done(result));
        })
        .map_err(|_| "Unable to start sender worker.")?;
    // As soon as a Qt confirmation goes back to the worker, assume delivery
    // could be unknown on cancellation (Offering may still be in the queue).
    let mut may_have_offered = false;
    let mut receipt_action: Option<ReceiptAction> = None;
    let result = loop {
        if !qt.poll() {
            break None;
        }
        if !awake.is_current() || unsafe { opendrop_qt_outgoing_live() } != 1 {
            break Some(if may_have_offered {
                Outcome::Unknown
            } else {
                Outcome::Failed("Stopped before the file offer. Nothing was sent.")
            });
        }
        let clicked = unsafe { opendrop_qt_outgoing_action() };
        if clicked == CHECK_RECEIPT {
            if receipt_action.take().is_some_and(|action| {
                action.forward(|| awake.is_current() && unsafe { opendrop_qt_outgoing_live() } == 1)
            }) {
                status("Checking the original receiver for its delivery receipt. No file will be sent.");
            }
        } else if clicked > 0 && receipt_action.is_none() && choices.send(clicked as usize).is_ok()
        {
            status("Checking that the selected receiver is still nearby…");
        }
        match events.recv_timeout(UI_EVENT_POLL) {
            Ok(Event::Prepared(name, size)) => status(&format!("Choose the receiver for {name} ({size} bytes). Nearby listings are not verified; compare the code on both devices.")),
            Ok(Event::Peers(rows)) => unsafe {
                opendrop_qt_outgoing_clear_peers();
                for (id, label) in rows {
                    if let Ok(label) = CString::new(label) { opendrop_qt_outgoing_row(id as i32, label.as_ptr()); }
                }
            },
            Ok(Event::Compare(pair, reply)) => {
                status("Compare the code on both devices. A match does not accept the file for the recipient.");
                if let Ok(confirmed) = pair.confirm_in_qt() {
                    if awake.is_current() && unsafe { opendrop_qt_outgoing_live() } == 1 {
                        may_have_offered = true;
                        let _ = reply.send(confirmed);
                        status("Waiting for the receiver to confirm the matching code…");
                    }
                }
            }
            Ok(Event::Offering) => status("Waiting for the recipient to accept the exact file, transfer and verify it…"),
            Ok(Event::ReceiptAvailable(action)) => {
                if may_have_offered && receipt_action.is_none() && action.remaining_ms().is_some_and(|ms| {
                    unsafe { opendrop_qt_outgoing_receipt(ms) == 1 }
                }) {
                    status("Delivery unknown. You can check the original receiver for its receipt once, without resending.");
                    receipt_action = Some(action);
                }
            }
            Ok(Event::Done(result)) => break Some(result),
            Err(mpsc::RecvTimeoutError::Disconnected) => break Some(if may_have_offered { Outcome::Unknown } else { Outcome::Failed("Sharing stopped. Nothing was sent.") }),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    };
    sharing.revoke();
    drop(receipt_action);
    drop(choices);
    let _ = job.join();
    if let Some(outcome) = settle_result(result, events.try_iter()) {
        keep_result(&qt, outcome.message());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn local_send_unavailable_never_enters_file_or_profile_chooser() {
        let checked = Cell::new(0);
        let result: Result<(), _> = after_local_link(
            || {
                checked.set(checked.get() + 1);
                Ok(())
            },
            || Err(discovery::ChooseFailure::NoSupportedLink),
            || panic!("must not choose a file or create a private profile without usable link"),
        );
        assert_eq!(
            result,
            Err(discovery::ChooseFailure::NoSupportedLink.message())
        );
        assert_eq!(checked.get(), 2);
    }

    #[test]
    fn local_send_unavailable_does_not_inspect_route_after_owner_loss() {
        let result: Result<(), _> = after_local_link(
            || Err("original owner stopped"),
            || panic!("must not check the route without the original owner"),
            || panic!("must not continue after owner loss"),
        );
        assert_eq!(result, Err("original owner stopped"));
    }

    #[test]
    fn local_send_unavailable_does_not_enter_chooser_after_owner_changes_during_link_check() {
        let current = Cell::new(true);
        let result: Result<(), _> = after_local_link(
            || current.get().then_some(()).ok_or("original owner stopped"),
            || {
                current.set(false);
                Ok(())
            },
            || panic!("matching link alone cannot permit the next stage"),
        );
        assert_eq!(result, Err("original owner stopped"));
    }

    #[test]
    fn local_send_unavailable_reports_owner_loss_even_if_link_check_also_failed() {
        let current = Cell::new(true);
        let result: Result<(), _> = after_local_link(
            || current.get().then_some(()).ok_or("original owner stopped"),
            || {
                current.set(false);
                Err(discovery::ChooseFailure::NoSupportedLink)
            },
            || panic!("failed link and owner loss cannot continue"),
        );
        assert_eq!(result, Err("original owner stopped"));
    }

    #[test]
    fn local_send_unavailable_setup_failure_does_not_reopen_chooser() {
        let times = Cell::new(0);
        let result = after_local_link(
            || Ok(()),
            || Ok(()),
            || {
                times.set(times.get() + 1);
                Err::<(), _>("No file selected")
            },
        );
        assert_eq!(result, Err("No file selected"));
        assert_eq!(times.get(), 1);
    }

    #[test]
    fn receipt_signal_is_explicit_local_and_not_reusable() {
        for (expired, live, forwarded) in [
            (false, true, true),
            (true, true, false),
            (false, false, false),
        ] {
            let (command, listener) = mpsc::sync_channel(1);
            let now = Instant::now();
            let until = if expired {
                now
            } else {
                now + Duration::from_secs(1)
            };
            let action = ReceiptAction { until, command };
            assert!(matches!(
                listener.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            assert_eq!(action.forward(|| live), forwarded);
            assert_eq!(
                wait_for_receipt_action(&listener, || Some(Duration::from_secs(1))),
                forwarded
            );
            assert!(matches!(
                listener.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
    }

    #[test]
    fn receipt_wait_rechecks_owner_after_a_queued_click() {
        let (command, listener) = mpsc::sync_channel(1);
        command.try_send(()).unwrap();
        let mut checks = 0;
        assert!(!wait_for_receipt_action(&listener, || {
            checks += 1;
            (checks == 1).then_some(Duration::from_secs(1))
        }));
        assert_eq!(checks, 2);
    }

    #[test]
    fn missing_or_interrupted_receipt_never_means_delivered_or_resend() {
        for e in [
            SendError::UncertainCompletion,
            SendError::Cancelled,
            SendError::Protocol("receipt"),
            SendError::Io(std::io::Error::other("connection lost")),
        ] {
            assert_eq!(send_result(Err(e)), Outcome::Unknown);
        }
        assert_eq!(send_result(Err(SendError::Rejected)), Outcome::Declined);
        assert!(Outcome::Unknown.message().contains("Do not resend"));
    }
    #[test]
    fn owner_stop_preserves_only_an_already_authenticated_receipt() {
        let events = || [Event::Offering, Event::Done(Outcome::Delivered)].into_iter();
        assert_eq!(
            settle_result(Some(Outcome::Unknown), events()),
            Some(Outcome::Delivered)
        );
        assert_eq!(settle_result(None, events()), None);
        for outcome in [
            Outcome::Unknown,
            Outcome::Declined,
            Outcome::Failed("stopped"),
        ] {
            assert_eq!(
                settle_result(Some(Outcome::Unknown), [Event::Done(outcome)].into_iter()),
                Some(Outcome::Unknown)
            );
        }
    }
    #[test]
    fn stop_revokes_original_owner_and_worker_signal_even_if_cleanup_is_repeated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = local::fresh_profile(&tmp.path().join("first")).unwrap();
        let (_held_by_worker, original) = OneTimeGuest::start_explicit_fresh(
            &dir,
            NewInstallationNoProtectedIdentity,
            AwakeEpoch::start().unwrap(),
        )
        .unwrap();
        let signal = Arc::new(AtomicBool::new(true));
        let mut sharing = Sharing {
            owner: Some(original),
            active: signal.clone(),
        };
        sharing.revoke();
        assert!(!signal.load(Ordering::Acquire));
        assert!(sharing.owner.is_none());
        drop(sharing);
        assert!(!signal.load(Ordering::Acquire));
    }
    #[test]
    fn sender_does_not_accept_configured_identity_endpoint_or_cli_source() {
        for arg in [
            "--private-root",
            "--tls-identity-root",
            "--connect-guest",
            "/tmp/file",
        ] {
            let args = vec!["--send".to_string(), arg.to_owned(), "ignored".into()];
            assert_ne!(args, ["--send"]);
            assert!(super::super::Settings::parse(args).is_err());
        }
    }
}
