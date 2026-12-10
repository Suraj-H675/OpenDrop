//! Explicit, in-process Linux guest sender. This module does not discover a
//! peer, open sockets, choose a profile or issue receive-side consent. The
//! native foreground host must select it only for a new, empty guest state;
//! never use it when a protected identity is expected or failed to load.
mod awake;
pub use awake::AwakeEpoch;

use crate::{
    linux_source::SelectedSource,
    recovery::{recover_committed, PendingRecovery},
    sender::{connect_guest, prepare_offer, AuthenticatedSender, PendingPairing},
    Result, SendError,
};
use opendrop_core::{guest_tls::LocalGuestIdentity, journal::Receipt};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const RECEIPT_WINDOW: Duration = Duration::from_secs(60);
const SOCKET_TICK: Duration = Duration::from_millis(100);

/// Keep this non-cloneable guard on the original foreground owner. Shut down
/// by dropping it, not by replacing the socket worker or starting a new guest.
#[must_use = "dropping the foreground guard ends this guest and its receipt window"]
pub struct ForegroundGuestOwner(Arc<OwnerState>);

impl Drop for ForegroundGuestOwner {
    fn drop(&mut self) {
        self.0.alive.store(false, Ordering::Release);
        self.0.original_transport.store(false, Ordering::Release);
        self.0.discard_receipt();
    }
}

struct OwnerState {
    alive: Arc<AtomicBool>,
    awake: AwakeEpoch,
    // The SAS protocol may revoke the original transport (e.g. different
    // codes). That must not be confused with permanent foreground revocation.
    original_transport: Arc<AtomicBool>,
    idle_receipt: Mutex<Option<LiveRecord>>,
    receipt_changed: Condvar,
}

impl OwnerState {
    fn new(awake: AwakeEpoch) -> Arc<Self> {
        Arc::new(Self {
            alive: Arc::new(AtomicBool::new(true)),
            awake,
            original_transport: Arc::new(AtomicBool::new(true)),
            idle_receipt: Mutex::new(None),
            receipt_changed: Condvar::new(),
        })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.awake.is_current()
    }

    fn require_alive(&self) -> Result<()> {
        if self.is_alive() {
            Ok(())
        } else {
            Err(SendError::Cancelled)
        }
    }

    // Taking the slot wakes the timer and leaves nothing for a later owner to
    // inherit. Drop the signing identity and scoped credential outside the lock.
    fn take_receipt(&self) -> Option<LiveRecord> {
        let record = self
            .idle_receipt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        self.receipt_changed.notify_all();
        record
    }

    fn discard_receipt(&self) {
        drop(self.take_receipt());
    }

    fn expire_receipt(&self, until: Instant) {
        let mut slot = self
            .idle_receipt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while slot.is_some() {
            let wait = until.saturating_duration_since(Instant::now());
            if wait.is_zero() || !self.is_alive() {
                break;
            }
            (slot, _) = self
                .receipt_changed
                .wait_timeout(slot, wait.min(SOCKET_TICK))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let expired = slot.take();
        drop(slot);
        drop(expired);
    }
}

/// No signer import, cloning, file persistence, or trusted-profile fallback.
pub struct OneTimeGuest {
    identity: LocalGuestIdentity,
    owner: Arc<OwnerState>,
}

impl OneTimeGuest {
    pub fn start_explicit_fresh(
        root: &std::fs::File,
        expected: opendrop_core::identity_profile::ExpectedProtectedIdentity,
        awake: AwakeEpoch,
    ) -> Result<(Self, ForegroundGuestOwner)> {
        let owner = OwnerState::new(awake);
        owner.require_alive()?;
        let identity = opendrop_core::linux_one_time::for_explicit_new_root(root, expected)?;
        owner.require_alive()?;
        Ok((
            Self {
                identity,
                owner: owner.clone(),
            },
            ForegroundGuestOwner(owner),
        ))
    }

    /// Supply an already owner-selected private LAN route. The engine bounds
    /// socket waits and binds the entire flow to the original foreground guard.
    pub fn connect(self, transport: TcpStream) -> Result<LinuxPairing> {
        self.owner.require_alive()?;
        bound_socket(&transport)?;
        let capped = OwnerIo::new(transport, &self.owner, None);
        let pending = connect_guest(
            capped,
            &self.identity,
            self.owner.original_transport.clone(),
        )?;
        self.owner.require_alive()?;
        Ok(LinuxPairing {
            identity: self.identity,
            owner: self.owner,
            pending,
        })
    }
}

type SocketIo = OwnerIo<TcpStream, fn() -> Instant>;

pub struct LinuxPairing {
    identity: LocalGuestIdentity,
    owner: Arc<OwnerState>,
    pending: PendingPairing<SocketIo>,
}

impl LinuxPairing {
    /// Only the native owner gesture takes place here; return its one-use result
    /// to the socket worker instead of blocking the Qt dispatcher for the peer.
    pub fn confirm_in_qt(self) -> Result<LinuxAwaitPeer> {
        self.owner.require_alive()?;
        let confirmed = self.pending.capture_linux_owner_confirmation()?;
        self.owner.require_alive()?;
        Ok(LinuxAwaitPeer {
            identity: self.identity,
            owner: self.owner,
            confirmed,
        })
    }
}

pub struct LinuxAwaitPeer {
    identity: LocalGuestIdentity,
    owner: Arc<OwnerState>,
    confirmed: crate::sender::LocallyConfirmed<SocketIo>,
}

impl LinuxAwaitPeer {
    /// Run on the socket worker, not the foreground Qt event loop.
    pub fn wait_for_peer(self) -> Result<LinuxSession> {
        self.owner.require_alive()?;
        let sender = self.confirmed.await_peer()?;
        self.owner.require_alive()?;
        Ok(LinuxSession {
            identity: self.identity,
            owner: self.owner,
            sender,
        })
    }
}

pub struct LinuxSession {
    identity: LocalGuestIdentity,
    owner: Arc<OwnerState>,
    sender: AuthenticatedSender<SocketIo>,
}

impl LinuxSession {
    /// One fresh exact offer. Details come from the owner's pinned source;
    /// the shared sender independently verifies the bytes while sending.
    pub fn send_one(self, source: SelectedSource) -> Result<OneTimeOutcome> {
        self.owner.require_alive()?;
        let (name, size, digest, mut bytes) = source.into_parts();
        let offered = prepare_offer(&self.identity, &name, size, digest)?;
        let mut retained = None;
        let result = self
            .sender
            .send_with_recovery(&offered, &mut bytes, |record| {
                self.owner.require_alive()?;
                // This callback receives only the exact record from verified
                // GuestReady on this consuming sender/session, before file data.
                retained = Some(record);
                Ok(())
            });
        match result {
            Ok(receipt) if self.owner.is_alive() => Ok(OneTimeOutcome::Delivered(receipt)),
            Ok(_) => Err(SendError::UncertainCompletion),
            Err(SendError::UncertainCompletion) => {
                let record = retained.ok_or(SendError::UncertainCompletion)?;
                Ok(OneTimeOutcome::Uncertain(ReceiptOnly::retain(
                    self.owner,
                    self.identity,
                    record,
                )?))
            }
            Err(other) => Err(other),
        }
    }
}

pub enum OneTimeOutcome {
    Delivered(Receipt),
    Uncertain(ReceiptOnly),
}

struct LiveRecord {
    identity: LocalGuestIdentity,
    scope: PendingRecovery,
}

/// Single-use receipt query capability. Not a signer/export surface and not
/// valid across restart. Expiry or original-owner shutdown drops idle secrets.
pub struct ReceiptOnly {
    until: Instant,
    owner: Arc<OwnerState>,
}

impl ReceiptOnly {
    fn retain(
        owner: Arc<OwnerState>,
        identity: LocalGuestIdentity,
        scope: PendingRecovery,
    ) -> Result<Self> {
        let until = Instant::now()
            .checked_add(RECEIPT_WINDOW)
            .ok_or(SendError::UncertainCompletion)?;
        {
            let mut slot = owner
                .idle_receipt
                .lock()
                .map_err(|_| SendError::UncertainCompletion)?;
            if !owner.is_alive() || slot.is_some() {
                return Err(SendError::UncertainCompletion);
            }
            *slot = Some(LiveRecord { identity, scope });
        }
        let pending = Self { until, owner };
        let timer_owner = pending.owner.clone();
        thread::Builder::new()
            .name("opendrop-one-time-receipt-expiry".into())
            .spawn(move || timer_owner.expire_receipt(until))
            .map_err(|_| SendError::UncertainCompletion)?;
        Ok(pending)
    }

    /// Supply a new explicitly selected LAN stream. This can only query the
    /// original peer and offer, never replay or send file bytes. No replacement
    /// foreground handle can extend or re-enable this capability.
    pub fn query_once(self, transport: TcpStream) -> Result<Receipt> {
        self.check_valid()?;
        // A blocking caller-provided transport could hold the volatile
        // identity indefinitely. The public query accepts only a bounded socket.
        bound_socket(&transport).map_err(|_| SendError::UncertainCompletion)?;
        self.query_over(transport)
    }

    fn check_valid(&self) -> Result<()> {
        if !self.owner.is_alive() || Instant::now() >= self.until {
            return Err(SendError::UncertainCompletion);
        }
        Ok(())
    }

    fn query_over<T: Read + Write>(self, transport: T) -> Result<Receipt> {
        self.check_valid()?;
        let live = self
            .owner
            .take_receipt()
            .ok_or(SendError::UncertainCompletion)?;
        let capped = OwnerIo::new(transport, &self.owner, Some(self.until));
        let receipt = recover_committed(
            capped,
            &live.identity,
            &live.scope,
            self.owner.alive.clone(),
        )
        .map_err(|_| SendError::UncertainCompletion)?;
        self.check_valid()?;
        Ok(receipt)
    }
}

impl Drop for ReceiptOnly {
    fn drop(&mut self) {
        self.owner.discard_receipt();
    }
}

fn bound_socket(transport: &TcpStream) -> io::Result<()> {
    transport.set_read_timeout(Some(SOCKET_TICK))?;
    transport.set_write_timeout(Some(SOCKET_TICK))
}

// Guard raw I/O *under* TLS, including its own handshake writes and flushes.
// An operation begun while authorized but returning past revocation or expiry
// cannot authorize any later operation or produce accepted receipt evidence.
struct OwnerIo<T, F> {
    inner: T,
    owner: Arc<OwnerState>,
    until: Option<Instant>,
    now: F,
}

impl<T> OwnerIo<T, fn() -> Instant> {
    fn new(inner: T, owner: &Arc<OwnerState>, until: Option<Instant>) -> Self {
        Self {
            inner,
            owner: owner.clone(),
            until,
            now: Instant::now,
        }
    }
}

impl<T, F: Fn() -> Instant> OwnerIo<T, F> {
    fn within(&self) -> io::Result<()> {
        if !self.owner.is_alive() {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "original one-time guest foreground owner stopped",
            ))
        } else if self.until.is_some_and(|until| (self.now)() >= until) {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "one-time receipt window expired",
            ))
        } else {
            Ok(())
        }
    }

    fn operate<U>(&mut self, operation: impl FnOnce(&mut T) -> io::Result<U>) -> io::Result<U> {
        self.within()?;
        let result = operation(&mut self.inner);
        self.within()?;
        result
    }
}

impl<T: Read, F: Fn() -> Instant> Read for OwnerIo<T, F> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.operate(|inner| inner.read(b))
    }
}
impl<T: Write, F: Fn() -> Instant> Write for OwnerIo<T, F> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.operate(|inner| inner.write(b))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.operate(|inner| inner.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opendrop_core::{
        identity::Sha256Digest,
        identity_profile::ExpectedProtectedIdentity::NewInstallationNoProtectedIdentity,
        wire::WireRecoveryCredential,
    };
    use sha2::{Digest, Sha256};

    fn fresh_guest() -> (OneTimeGuest, ForegroundGuestOwner) {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = std::fs::File::open(root.path()).unwrap();
        let offset = Arc::new(std::sync::atomic::AtomicI64::new(0));
        OneTimeGuest::start_explicit_fresh(
            &root,
            NewInstallationNoProtectedIdentity,
            awake::test_epoch(offset),
        )
        .unwrap()
    }

    fn record(sender: &LocalGuestIdentity) -> PendingRecovery {
        let (receiver, _owner) = fresh_guest();
        let digest = Sha256Digest::parse(&crate::sender::hex_sha(&Sha256::digest(b"a"))).unwrap();
        let offer = prepare_offer(sender, "a.txt", 1, digest).unwrap();
        PendingRecovery::new(
            offer.file_offer().clone(),
            sender.public_key().fingerprint(),
            receiver.identity.public_key().clone(),
            receiver.identity.device_id().clone(),
            WireRecoveryCredential::from_authenticated_bytes([7; 32]).unwrap(),
        )
        .unwrap()
    }

    struct NoIo;

    impl Read for NoIo {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("rejected query must not touch the stream")
        }
    }

    impl Write for NoIo {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("rejected query must not touch the stream")
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("rejected query must not touch the stream")
        }
    }

    #[test]
    fn receipt_window_checks_after_io_and_prevents_even_flush_at_the_deadline() {
        use std::cell::Cell;
        let before = Instant::now();
        let until = before.checked_add(Duration::from_secs(1)).unwrap();
        let calls = Cell::new(0usize);
        let (_guest, owner) = fresh_guest();
        let mut g = OwnerIo {
            inner: io::Cursor::new(b"data"),
            owner: owner.0.clone(),
            until: Some(until),
            now: || {
                let n = calls.get();
                calls.set(n + 1);
                if n == 0 {
                    before
                } else {
                    until
                }
            },
        };
        assert_eq!(
            g.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(g.inner.position(), 1); // started in-window; completion didn't authorize bytes
        let mut g = OwnerIo {
            inner: NoIo,
            owner: owner.0.clone(),
            until: Some(until),
            now: || until,
        };
        assert_eq!(
            g.flush().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            g.write(&[1]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            g.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn expired_receipt_scope_cannot_start_io() {
        let (guest, _owner) = fresh_guest();
        let scope = record(&guest.identity);
        *guest.owner.idle_receipt.lock().unwrap() = Some(LiveRecord {
            identity: guest.identity,
            scope,
        });
        let query = ReceiptOnly {
            until: Instant::now(),
            owner: guest.owner,
        };
        assert!(matches!(
            query.query_over(NoIo),
            Err(SendError::UncertainCompletion)
        ));
    }

    #[test]
    fn receipt_record_from_another_identity_cannot_start_io() {
        let (original, _original_owner) = fresh_guest();
        let (guest, _owner) = fresh_guest();
        let query =
            ReceiptOnly::retain(guest.owner, guest.identity, record(&original.identity)).unwrap();
        assert!(matches!(
            query.query_over(NoIo),
            Err(SendError::UncertainCompletion)
        ));
    }

    #[test]
    fn owner_shutdown_clears_scope_and_replacement_owner_cannot_revive_it() {
        let (a, owner_a) = fresh_guest();
        let (b, _owner_b) = fresh_guest();
        let scope = record(&a.identity);
        let original_state = a.owner.clone();
        let query = ReceiptOnly::retain(a.owner, a.identity, scope).unwrap();
        assert!(original_state.idle_receipt.lock().unwrap().is_some());
        drop(owner_a);
        assert!(!original_state.is_alive());
        assert!(!original_state.original_transport.load(Ordering::Acquire));
        assert!(original_state.idle_receipt.lock().unwrap().is_none());
        assert!(b.owner.is_alive());
        assert!(matches!(
            query.query_over(NoIo),
            Err(SendError::UncertainCompletion)
        ));
        let mut original_transport = OwnerIo::new(NoIo, &original_state, None);
        assert_eq!(
            original_transport.flush().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(b.owner.is_alive());
    }

    struct StopOnWrite(Option<ForegroundGuestOwner>);

    impl Read for StopOnWrite {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("owner shutdown must prevent the next read")
        }
    }

    impl Write for StopOnWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            drop(self.0.take().expect("only first write may touch stream"));
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            panic!("owner shutdown must prevent the next flush")
        }
    }

    #[test]
    fn revocation_during_a_raw_write_rejects_its_result_and_followup_io() {
        for receipt_mode in [false, true] {
            let (guest, owner) = fresh_guest();
            let until = receipt_mode.then(|| Instant::now() + RECEIPT_WINDOW);
            let mut transport = OwnerIo::new(StopOnWrite(Some(owner)), &guest.owner, until);
            for result in [
                transport.write(&[1]).map(|_| ()),
                transport.write(&[2]).map(|_| ()),
                transport.read(&mut [0]).map(|_| ()),
                transport.flush(),
            ] {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
            }
        }
    }

    #[test]
    fn suspend_seen_by_worker_invalidates_started_io_without_waiting_for_qt() {
        let offset = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let awake = awake::test_epoch(offset.clone());
        let state = OwnerState::new(awake);
        let mut transport = OwnerIo::new(io::Cursor::new(b"receipt"), &state, None);
        let result = transport.operate(|io| {
            let result = io.read(&mut [0; 1]);
            // Kernel CLOCK_BOOTTIME advanced while userspace was suspended.
            offset.store(1_000_000_000, Ordering::Release);
            result
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(transport.inner.position(), 1);
        // No UI callback or explicit foreground revoke supplied the refusal.
        assert!(state.alive.load(Ordering::Acquire));
        assert!(!state.is_alive());
        let mut followup = OwnerIo::new(NoIo, &state, None);
        assert!(followup.flush().is_err());
    }

    #[test]
    fn an_in_flight_receipt_query_ends_when_its_original_owner_closes() {
        let (guest, owner) = fresh_guest();
        let state = guest.owner.clone();
        let scope = record(&guest.identity);
        let query = ReceiptOnly::retain(guest.owner, guest.identity, scope).unwrap();
        assert!(matches!(
            query.query_over(StopOnWrite(Some(owner))),
            Err(SendError::UncertainCompletion)
        ));
        assert!(!state.is_alive());
        assert!(state.idle_receipt.lock().unwrap().is_none());
    }

    #[test]
    fn socket_state_does_not_own_the_receipt_and_dropping_scope_clears_it() {
        let (guest, _owner) = fresh_guest();
        let state = guest.owner.clone();
        // A phase/transport that ended is distinct from foreground shutdown.
        state.original_transport.store(false, Ordering::Release);
        assert!(state.is_alive());
        let scope = record(&guest.identity);
        let query = ReceiptOnly::retain(guest.owner, guest.identity, scope).unwrap();
        assert!(query.check_valid().is_ok());
        assert!(state.idle_receipt.lock().unwrap().is_some());
        drop(query);
        assert!(state.idle_receipt.lock().unwrap().is_none());
        assert!(state.is_alive());
    }

    #[test]
    fn idle_expiry_discards_scope_without_closing_the_foreground_owner() {
        let (guest, _owner) = fresh_guest();
        let state = guest.owner.clone();
        let scope = record(&guest.identity);
        let query = ReceiptOnly::retain(guest.owner, guest.identity, scope).unwrap();
        assert!(state.idle_receipt.lock().unwrap().is_some());
        state.expire_receipt(Instant::now());
        assert!(state.idle_receipt.lock().unwrap().is_none());
        assert!(state.is_alive());
        assert!(matches!(
            query.query_over(NoIo),
            Err(SendError::UncertainCompletion)
        ));
    }
}
