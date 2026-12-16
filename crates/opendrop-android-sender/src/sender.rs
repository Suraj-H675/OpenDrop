//! Bounded, real mutually authenticated TLS sender, no parallel data plane.
use crate::{Result, SendError};
use opendrop_core::guest::{
    GuestHello, GuestTranscript, P256Spki, TlsSide, TransferSide, HELLO_LEN, PAIRING_DEADLINE,
};
use opendrop_core::guest_recovery::GuestOfferV1;
use opendrop_core::guest_tls::{
    self, AwaitingPeerConfirmation, GuestConfirmation, LocalGuestIdentity, ProvisionalTlsPeer,
    VerifiedGuestSession, CONFIRM_LEN,
};
use opendrop_core::identity::{Sha256Digest, TransferId};
use opendrop_core::journal::Receipt;
use opendrop_core::wire::{self, Control, Frame};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

const INTRO_LIMIT: Duration = Duration::from_secs(8);
const FRAME_LIMIT: Duration = Duration::from_secs(8);
const TRANSFER_LIMIT: Duration = Duration::from_secs(600);
// The Linux owner has up to 125 seconds to accept an exact Offer after
// bilateral SAS. Waiting only a normal 8-second wire-frame budget here
// would cause a legitimate human-reviewed transfer to time out.
const OFFER_CONSENT_LIMIT: Duration = Duration::from_secs(125);
const COMPLETE_LIMIT: Duration = Duration::from_secs(45);
const FILE_CHUNK: usize = 32 * 1024;
const MAX_HANDSHAKE_ROUNDS: usize = 64;

fn check_active(active: &AtomicBool, deadline: Instant) -> Result<()> {
    if !active.load(Ordering::Acquire) {
        return Err(SendError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(SendError::Protocol("sender deadline exceeded"));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("foreground transport stopped by its owner")]
struct OwnerStop;

fn stopped_transport() -> io::Error {
    // read_exact and write_all retry Interrupted; this owner will not resume.
    io::Error::new(io::ErrorKind::ConnectionAborted, OwnerStop)
}

fn transport_error(error: io::Error) -> SendError {
    if is_owner_stop(&error) {
        SendError::Cancelled
    } else {
        error.into()
    }
}

fn is_owner_stop(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|cause| cause.is::<OwnerStop>())
}

fn wire_error(error: opendrop_core::Error) -> SendError {
    match error {
        opendrop_core::Error::Io(ref io) if is_owner_stop(io) => SendError::Cancelled,
        other => other.into(),
    }
}

/// A per-operation deadline that survives short socket timeouts and
/// fragmentation; the Android transport must configure 250ms SO_RCVTIMEO.
pub(crate) struct DeadlineIo<'a, T> {
    pub(crate) inner: &'a mut T,
    pub(crate) deadline: Instant,
    pub(crate) active: &'a AtomicBool,
}

impl<T: Read> Read for DeadlineIo<'_, T> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            if !self.active.load(Ordering::Acquire) {
                return Err(stopped_transport());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "read deadline"));
            }
            match self.inner.read(output) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
}

impl<T: Write> Write for DeadlineIo<'_, T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            if !self.active.load(Ordering::Acquire) {
                return Err(stopped_transport());
            }
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "write deadline"));
            }
            match self.inner.write(bytes) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        // Pass through the underlying flush result. In particular, do not
        // synthesize cancellation after buffered protocol bytes were accepted.
        self.inner.flush()
    }
}

pub(crate) fn deadline(now: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(now)
        .ok_or(SendError::Protocol("deadline overflow"))
}

fn write_control<T: Read + Write>(
    tls: &mut StreamOwned<ClientConnection, T>,
    value: Control,
    active: &AtomicBool,
) -> Result<()> {
    Frame::Control(value)
        .write_to(&mut DeadlineIo {
            inner: tls,
            deadline: deadline(FRAME_LIMIT)?,
            active,
        })
        .map_err(wire_error)?;
    tls.flush()?;
    Ok(())
}

fn read_frame<T: Read + Write>(
    tls: &mut StreamOwned<ClientConnection, T>,
    active: &AtomicBool,
    limit: Duration,
) -> Result<Frame> {
    Frame::read_from(&mut DeadlineIo {
        inner: tls,
        deadline: deadline(limit)?,
        active,
    })
    .map_err(wire_error)
}

// This part of the authenticated dialogue can report an exact refusal, but
// a generic failure or cancel does not prove the recipient chose Decline.
fn credential_for_exact_offer(
    response: Control,
    offered: &TransferId,
) -> Result<wire::WireRecoveryCredential> {
    match response {
        Control::GuestReady(id, token) if &id == offered => Ok(token),
        Control::Decline(id) if &id == offered => Err(SendError::Rejected),
        _ => Err(SendError::Protocol("unexpected ready response")),
    }
}

// Before entering the End operation a stopped attempt is known not to
// have sent End. Once attempted, a short write or failed flush cannot prove
// whether the receiver got the frame; only exact receipt recovery is safe.
fn finish_with_receipt<R>(
    active: &AtomicBool,
    send_end_and_read_reply: impl FnOnce() -> Result<R>,
) -> Result<R> {
    if !active.load(Ordering::Acquire) {
        return Err(SendError::Cancelled);
    }
    send_end_and_read_reply().map_err(|_| SendError::UncertainCompletion)
}

/// Stream a URI twice rather than loading it. A provider may change or
/// revoke its grant between passes: a second hashing pass at send time and
/// receiver-side independent digest both reject mutated content.
pub fn prehash_source(
    source: &mut impl Read,
    declared_size: Option<u64>,
) -> Result<(u64, Sha256Digest)> {
    prehash_with(declared_size, |block| Ok(source.read(block)?))
}

// Only the pre-Offer pass settles this marker as cancellation. Payload reads
// and receipt/End disposition keep their existing error paths.
#[cfg(any(target_os = "android", test))]
#[derive(Debug, thiserror::Error)]
#[error("source preparation stopped by this foreground owner")]
pub(crate) struct OwnedSourceStop;

#[cfg(any(target_os = "android", test))]
pub(crate) fn prehash_for_owner<R: Read>(
    active: &AtomicBool,
    declared_size: Option<u64>,
    open: impl FnOnce() -> Result<R>,
) -> Result<(u64, Sha256Digest)> {
    let check_owner = || {
        if active.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(SendError::Cancelled)
        }
    };
    let classify = |error| match error {
        SendError::Io(ref e)
            if e.get_ref()
                .is_some_and(|cause| cause.is::<OwnedSourceStop>()) =>
        {
            SendError::Cancelled
        }
        other => other,
    };
    check_owner()?;
    let mut source = open().map_err(classify)?;
    let hash = prehash_with(declared_size, |block| {
        check_owner()?;
        source.read(block).map_err(|e| classify(SendError::Io(e)))
    })?;
    // UriStream closes the provider in Drop. Settle a successful hash only
    // after cleanup, which can overlap an owner stop. Errors above stay errors.
    drop(source);
    check_owner()?;
    Ok(hash)
}

fn prehash_with(
    declared_size: Option<u64>,
    mut read: impl FnMut(&mut [u8]) -> Result<usize>,
) -> Result<(u64, Sha256Digest)> {
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut block = [0u8; FILE_CHUNK];
    loop {
        let count = read(&mut block)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(SendError::Protocol("file length overflow"))?;
        if total > wire::MAX_FILE {
            return Err(SendError::Protocol("file exceeds 64 MiB guest limit"));
        }
        hash.update(&block[..count]);
    }
    if declared_size.is_some_and(|claimed| claimed != total) {
        return Err(SendError::Protocol(
            "source provider declared inconsistent size",
        ));
    }
    Ok((total, Sha256Digest::parse(&hex_sha(&hash.finalize()))?))
}

pub(crate) fn hex_sha(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(digest.len() * 2);
    for part in digest {
        write!(&mut text, "{part:02x}").expect("write hex to String");
    }
    text
}

/// Construct the existing S1 FileOffer (one per TLS session), not a second
/// wire format. MIME is metadata for Android's local UI only; S1 wire does not
/// yet convey MIME and the sender must not claim otherwise.
pub fn prepare_offer(
    identity: &LocalGuestIdentity,
    name: &str,
    size: u64,
    digest: Sha256Digest,
) -> Result<GuestOfferV1> {
    opendrop_core::identity::validate_file_name(name)?;
    if size > wire::MAX_FILE {
        return Err(SendError::Protocol("file too large"));
    }
    let mut id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| SendError::Protocol("unavailable OS randomness"))?;
    let transfer_id = TransferId::parse(&hex_sha(&id))?;
    let mut manifest = Sha256::new();
    manifest.update(b"OpenDrop/S1/SingleFileManifest/v1\0");
    manifest.update((name.len() as u16).to_be_bytes());
    manifest.update(name.as_bytes());
    manifest.update(size.to_be_bytes());
    manifest.update(digest.as_str().as_bytes());
    let manifest = Sha256Digest::parse(&hex_sha(&manifest.finalize()))?;
    Ok(GuestOfferV1::new(
        transfer_id,
        identity.public_key().fingerprint(),
        manifest,
        name.to_owned(),
        size,
        digest,
    )?)
}

/// Android's network binding and LAN-route selection live OUTSIDE the wire
/// layer. Transport may be a hosted loopback TcpStream or a network-specific
/// Android socket, and the TLS role is independent from logical file roles.
pub struct PendingPairing<T: Read + Write> {
    tls: StreamOwned<ClientConnection, T>,
    provisional: ProvisionalTlsPeer,
    receiver_spki: P256Spki,
    receiver_device: opendrop_core::identity::DeviceId,
    active: Arc<AtomicBool>,
}

pub fn connect_guest<T: Read + Write>(
    mut stream: T,
    identity: &LocalGuestIdentity,
    active: Arc<AtomicBool>,
) -> Result<PendingPairing<T>> {
    let started = deadline(INTRO_LIMIT)?;
    let client = identity.new_hello(TlsSide::Client, TransferSide::Sender)?;
    DeadlineIo {
        inner: &mut stream,
        deadline: started,
        active: active.as_ref(),
    }
    .write_all(&client.encoded())
    .map_err(transport_error)?;
    stream.flush()?;
    let mut bytes = [0u8; HELLO_LEN];
    DeadlineIo {
        inner: &mut stream,
        deadline: started,
        active: active.as_ref(),
    }
    .read_exact(&mut bytes)
    .map_err(transport_error)?;
    let server = GuestHello::parse(&bytes)?;
    let receiver_spki = server.public_key().clone();
    let receiver_device = server.device_id().clone();
    let transcript = GuestTranscript::new(client, server)?;
    if transcript.server().transfer_side() != TransferSide::Receiver {
        return Err(SendError::Protocol("peer is not a file receiver"));
    }
    let config = guest_tls::client_config(identity, &transcript)?;
    let mut connection = ClientConnection::new(
        config,
        ServerName::try_from("opendrop.invalid")
            .map_err(|_| SendError::Protocol("internal server name"))?
            .to_owned(),
    )
    .map_err(|_| SendError::Protocol("TLS client configuration failed"))?;
    let handshake_deadline = deadline(INTRO_LIMIT)?;
    for _ in 0..MAX_HANDSHAKE_ROUNDS {
        check_active(active.as_ref(), handshake_deadline)?;
        if !connection.is_handshaking() {
            break;
        }
        let mut io = DeadlineIo {
            inner: &mut stream,
            deadline: handshake_deadline,
            active: active.as_ref(),
        };
        match connection.complete_io(&mut io) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) if is_owner_stop(&error) => return Err(SendError::Cancelled),
            Err(_) => return Err(SendError::Protocol("strict mutual raw-key TLS failed")),
        }
    }
    if connection.is_handshaking() {
        return Err(SendError::Protocol("TLS handshake budget exceeded"));
    }
    let provisional =
        ProvisionalTlsPeer::from_completed_client(&connection, transcript, active.clone())?;
    Ok(PendingPairing {
        tls: StreamOwned::new(connection, stream),
        provisional,
        receiver_spki,
        receiver_device,
        active,
    })
}

pub struct AuthenticatedSender<T: Read + Write> {
    tls: StreamOwned<ClientConnection, T>,
    verified: VerifiedGuestSession,
    receiver_spki: P256Spki,
    receiver_device: opendrop_core::identity::DeviceId,
    active: Arc<AtomicBool>,
}

impl<T: Read + Write> PendingPairing<T> {
    pub fn displayed_code(&self) -> &str {
        self.provisional.displayed_code()
    }

    #[cfg(target_os = "android")]
    pub fn confirm_in_android_owner_ui(self) -> Result<AuthenticatedSender<T>> {
        let approved = self.provisional.request_android_owner_sas()?;
        finish_sas(
            self.tls,
            approved,
            self.receiver_spki,
            self.receiver_device,
            self.active,
        )
    }

    #[cfg(all(target_os = "linux", feature = "linux-one-time-qt"))]
    pub(crate) fn capture_linux_owner_confirmation(self) -> Result<LocallyConfirmed<T>> {
        let approved = self.provisional.request_linux_qt_sas()?;
        Ok(LocallyConfirmed {
            tls: self.tls,
            approved,
            receiver_spki: self.receiver_spki,
            receiver_device: self.receiver_device,
            active: self.active,
        })
    }
    #[cfg(all(feature = "hosted-guest-fixture", debug_assertions))]
    #[doc(hidden)]
    pub fn confirm_for_hosted_fixture(self) -> Result<AuthenticatedSender<T>> {
        let approved = self.provisional.approve_sas_for_hosted_guest_fixture()?;
        finish_sas(
            self.tls,
            approved,
            self.receiver_spki,
            self.receiver_device,
            self.active,
        )
    }
}

#[cfg(all(target_os = "linux", feature = "linux-one-time-qt"))]
pub(crate) struct LocallyConfirmed<T: Read + Write> {
    tls: StreamOwned<ClientConnection, T>,
    approved: AwaitingPeerConfirmation,
    receiver_spki: P256Spki,
    receiver_device: opendrop_core::identity::DeviceId,
    active: Arc<AtomicBool>,
}
#[cfg(all(target_os = "linux", feature = "linux-one-time-qt"))]
impl<T: Read + Write> LocallyConfirmed<T> {
    pub(crate) fn await_peer(self) -> Result<AuthenticatedSender<T>> {
        finish_sas(
            self.tls,
            self.approved,
            self.receiver_spki,
            self.receiver_device,
            self.active,
        )
    }
}
fn finish_sas<T: Read + Write>(
    mut tls: StreamOwned<ClientConnection, T>,
    approved: AwaitingPeerConfirmation,
    receiver_spki: P256Spki,
    receiver_device: opendrop_core::identity::DeviceId,
    active: Arc<AtomicBool>,
) -> Result<AuthenticatedSender<T>> {
    let outgoing = approved.outgoing_confirmation()?;
    DeadlineIo {
        inner: &mut tls,
        deadline: deadline(PAIRING_DEADLINE)?,
        active: active.as_ref(),
    }
    .write_all(outgoing.encoded())
    .map_err(transport_error)?;
    tls.flush()?;
    let mut input = [0u8; CONFIRM_LEN];
    DeadlineIo {
        inner: &mut tls,
        deadline: deadline(PAIRING_DEADLINE)?,
        active: active.as_ref(),
    }
    .read_exact(&mut input)
    .map_err(transport_error)?;
    let peer = GuestConfirmation::parse(&input)?;
    let verified = approved.verify_peer_then_finish(&peer)?;
    if !verified.is_active()
        || verified.local_transfer_side() != TransferSide::Sender
        || verified.logical_receiver_spki() != receiver_spki.fingerprint()
    {
        return Err(SendError::Protocol(
            "SAS role or receiver identity mismatch",
        ));
    }
    Ok(AuthenticatedSender {
        tls,
        verified,
        receiver_spki,
        receiver_device,
        active,
    })
}

impl<T: Read + Write> AuthenticatedSender<T> {
    /// Transfer one exact S1 Offer. A recovery verifier must be durably
    /// encrypted before ANY file byte is sent after GuestReady.
    pub fn send_one(
        self,
        offered: &GuestOfferV1,
        source: &mut impl Read,
        persist_recovery: impl FnOnce(&crate::recovery::PendingRecovery) -> Result<()>,
    ) -> Result<Receipt> {
        self.send_with_recovery(offered, source, |record| persist_recovery(&record))
    }

    // Deliberately crate-private: the only non-persistent owner is the
    // separate Linux one-time typestate, not a public persistence override.
    pub(crate) fn send_with_recovery(
        mut self,
        offered: &GuestOfferV1,
        source: &mut impl Read,
        retain_before_data: impl FnOnce(crate::recovery::PendingRecovery) -> Result<()>,
    ) -> Result<Receipt> {
        if !self.verified.is_active() || offered.sender() != self.verified.logical_sender_spki() {
            return Err(SendError::Protocol("wrong offer sender/session"));
        }
        let active = self.active.as_ref();
        write_control(
            &mut self.tls,
            Control::Offer(offered.file_offer().clone()),
            active,
        )?;
        let Frame::Control(response) = read_frame(&mut self.tls, active, OFFER_CONSENT_LIMIT)?
        else {
            return Err(SendError::Protocol("unexpected ready response"));
        };
        let credential = credential_for_exact_offer(response, offered.id())?;
        let recovery = crate::recovery::PendingRecovery::new(
            offered.file_offer().clone(),
            self.verified.logical_sender_spki(),
            self.receiver_spki,
            self.receiver_device,
            credential,
        )?;
        retain_before_data(recovery)?;

        let deadline = deadline(TRANSFER_LIMIT)?;
        let mut hash = Sha256::new();
        let mut count = 0u64;
        let mut buffer = [0u8; FILE_CHUNK];
        loop {
            check_active(active, deadline)?;
            let len = source.read(&mut buffer)?;
            if len == 0 {
                break;
            }
            count = count
                .checked_add(len as u64)
                .ok_or(SendError::Protocol("source length overflow"))?;
            if count > offered.file_offer().bytes {
                return Err(SendError::Protocol("source mutated after prehash"));
            }
            hash.update(&buffer[..len]);
            Frame::Data(buffer[..len].to_vec())
                .write_to(&mut DeadlineIo {
                    inner: &mut self.tls,
                    deadline,
                    active,
                })
                .map_err(wire_error)?;
        }
        if count != offered.file_offer().bytes
            || hex_sha(&hash.finalize()) != offered.file_offer().sha256.as_str()
        {
            return Err(SendError::Protocol(
                "source hash/length changed during streaming",
            ));
        }
        let reply = finish_with_receipt(active, || {
            write_control(&mut self.tls, Control::End(offered.id().clone()), active)?;
            read_frame(&mut self.tls, active, COMPLETE_LIMIT)
        })?;
        match reply {
            Frame::Control(Control::Complete(receipt))
                if self.verified.is_active()
                    && receipt.transfer_id == *offered.id()
                    && receipt.peer == offered.file_offer().peer
                    && receipt.manifest == offered.file_offer().manifest
                    && receipt.bytes == offered.file_offer().bytes
                    && receipt.sha256 == offered.file_offer().sha256 =>
            {
                Ok(receipt)
            }
            _ => Err(SendError::UncertainCompletion),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_test_id(digit: char) -> TransferId {
        TransferId::parse(&digit.to_string().repeat(32)).unwrap()
    }

    fn assert_unexpected_ready(response: Control, offered: &TransferId) {
        assert!(matches!(
            credential_for_exact_offer(response, offered),
            Err(SendError::Protocol("unexpected ready response"))
        ));
    }

    #[test]
    fn exact_decline_is_rejected_but_decline_for_another_offer_is_not() {
        let offer = offer_test_id('a');
        assert!(matches!(
            credential_for_exact_offer(Control::Decline(offer.clone()), &offer),
            Err(SendError::Rejected)
        ));
        assert_unexpected_ready(Control::Decline(offer_test_id('b')), &offer);
    }

    #[test]
    fn cancel_and_failure_do_not_claim_an_explicit_recipient_decline() {
        let offer = offer_test_id('a');
        for id in [offer.clone(), offer_test_id('b')] {
            assert_unexpected_ready(Control::Cancel(id.clone()), &offer);
            assert_unexpected_ready(Control::Failure(id), &offer);
        }
    }

    #[test]
    fn only_guest_ready_for_the_exact_offer_yields_a_recovery_credential() {
        let offer = offer_test_id('a');
        let credential = wire::WireRecoveryCredential::from_authenticated_bytes([1; 32]).unwrap();
        assert_eq!(
            credential_for_exact_offer(
                Control::GuestReady(offer.clone(), credential.clone()),
                &offer,
            )
            .unwrap(),
            credential
        );
        assert_unexpected_ready(Control::GuestReady(offer_test_id('b'), credential), &offer);
        assert_unexpected_ready(Control::Ready(offer.clone()), &offer);
    }

    #[test]
    fn uri_source_unknown_size_hashes_exact_bytes_without_buffering_whole_file() {
        let data: Vec<u8> = (0..109_007).map(|i| (i % 251) as u8).collect();
        let (size, hash) = prehash_source(&mut io::Cursor::new(&data), None).unwrap();
        assert_eq!(size, data.len() as u64);
        assert_eq!(hash.as_str(), hex_sha(&Sha256::digest(&data)));
        let error = prehash_source(&mut io::Cursor::new(&data), Some(size + 1)).unwrap_err();
        assert!(matches!(error, SendError::Protocol(_)));
    }

    struct NextRead<F>(F);
    impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for NextRead<F> {
        fn read(&mut self, block: &mut [u8]) -> io::Result<usize> {
            (self.0)(block)
        }
    }

    #[test]
    fn foreground_prehash_stops_before_open_between_chunks_and_at_eof() {
        let owner = AtomicBool::new(false);
        let unopened = || -> Result<io::Empty> { panic!("stopped owner opened a source") };
        assert!(matches!(
            prehash_for_owner(&owner, None, unopened),
            Err(SendError::Cancelled)
        ));
        for n in [1, 0] {
            owner.store(true, Ordering::Release);
            let mut reads = 0;
            let source = NextRead(|bytes: &mut [u8]| {
                reads += 1;
                assert_eq!(reads, 1);
                bytes[0] = 42;
                owner.store(false, Ordering::Release);
                Ok(n)
            });
            assert!(matches!(
                prehash_for_owner(&owner, None, || Ok(source)),
                Err(SendError::Cancelled)
            ));
            assert_eq!(reads, 1);
        }
    }

    #[test]
    fn foreground_prehash_classifies_only_the_explicit_owner_stop() {
        let owner = AtomicBool::new(true);
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Interrupted,
            io::ErrorKind::Other,
        ] {
            owner.store(true, Ordering::Release);
            let source = NextRead(|_: &mut [u8]| {
                owner.store(false, Ordering::Release);
                Err(io::Error::new(kind, OwnedSourceStop.to_string()))
            });
            assert!(matches!(prehash_for_owner(&owner, None, || Ok(source)),
                Err(SendError::Io(err)) if err.kind() == kind));
        }
        owner.store(true, Ordering::Release);
        let typed = || io::Error::new(io::ErrorKind::PermissionDenied, OwnedSourceStop);
        let open = || -> Result<io::Empty> { Err(SendError::Io(typed())) };
        assert!(matches!(
            prehash_for_owner(&owner, None, open),
            Err(SendError::Cancelled)
        ));
        let source = NextRead(|_: &mut [u8]| Err(typed()));
        assert!(matches!(
            prehash_for_owner(&owner, None, || Ok(source)),
            Err(SendError::Cancelled)
        ));
        assert!(matches!(
            prehash_for_owner(&owner, Some(1), || Ok(io::empty())),
            Err(SendError::Protocol(_))
        ));
        let good = b"foreground fixture";
        let result = prehash_for_owner(&owner, Some(good.len() as u64), || Ok(&good[..])).unwrap();
        assert_eq!(result.0, good.len() as u64);
        assert_eq!(result.1.as_str(), hex_sha(&Sha256::digest(good)));
    }

    #[test]
    fn foreground_prehash_settles_owner_after_source_cleanup() {
        struct StopOnClose<'a> {
            owner: &'a AtomicBool,
            data: Option<&'static [u8]>,
        }

        impl Read for StopOnClose<'_> {
            fn read(&mut self, block: &mut [u8]) -> io::Result<usize> {
                self.data
                    .as_mut()
                    .ok_or(io::ErrorKind::PermissionDenied)?
                    .read(block)
            }
        }

        impl Drop for StopOnClose<'_> {
            fn drop(&mut self) {
                self.owner.store(false, Ordering::Release);
            }
        }

        let owner = AtomicBool::new(true);
        let run = |data, size| {
            owner.store(true, Ordering::Release);
            let result = prehash_for_owner(&owner, Some(size), || {
                Ok(StopOnClose {
                    owner: &owner,
                    data,
                })
            });
            assert!(!owner.load(Ordering::Acquire), "source was not closed");
            result
        };

        assert!(matches!(run(Some(b"abc"), 3), Err(SendError::Cancelled)));
        assert!(matches!(
            run(Some(b"abc"), 4),
            Err(SendError::Protocol(
                "source provider declared inconsistent size"
            ))
        ));
        assert!(matches!(run(None, 3),
            Err(SendError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied));
    }

    struct RevokedUriReader;
    impl Read for RevokedUriReader {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "content URI revoked",
            ))
        }
    }

    #[test]
    fn revoked_uri_permission_fails_closed_without_an_offer() {
        assert!(matches!(
            prehash_source(&mut RevokedUriReader, None),
            Err(SendError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    struct UnlimitedUri {
        remaining: u64,
    }
    impl Read for UnlimitedUri {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let take = bytes.len().min(self.remaining as usize);
            bytes[..take].fill(0x66);
            self.remaining -= take as u64;
            Ok(take)
        }
    }

    #[test]
    fn unknown_size_stream_cannot_bypass_wire_64mib_limit() {
        let mut source = UnlimitedUri {
            remaining: wire::MAX_FILE + 1,
        };
        assert!(matches!(
            prehash_source(&mut source, None),
            Err(SendError::Protocol(_))
        ));
    }

    // Bound the standard helpers themselves. If DeadlineIo regresses to
    // Interrupted, fail immediately rather than spinning until a timeout.
    struct BoundedPolls<T> {
        inner: T,
        polls: usize,
    }

    impl<T> BoundedPolls<T> {
        fn poll(&mut self) {
            self.polls += 1;
            assert!(self.polls <= 2, "exact I/O retried a terminal stop");
        }
    }

    impl<T: Read> Read for BoundedPolls<T> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.poll();
            self.inner.read(bytes)
        }
    }

    impl<T: Write> Write for BoundedPolls<T> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.poll();
            self.inner.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    struct StopAfterProgress<'a>(&'a AtomicBool);

    impl Read for StopAfterProgress<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            assert!(self.0.swap(false, Ordering::AcqRel));
            bytes[0] = 0x42;
            Ok(1)
        }
    }

    impl Write for StopAfterProgress<'_> {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            assert!(self.0.swap(false, Ordering::AcqRel));
            Ok(1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn bounded<'a, T>(inner: &'a mut T, active: &'a AtomicBool) -> BoundedPolls<DeadlineIo<'a, T>> {
        BoundedPolls {
            inner: DeadlineIo {
                inner,
                deadline: deadline(Duration::from_secs(30)).unwrap(),
                active,
            },
            polls: 0,
        }
    }

    #[test]
    fn owner_stop_terminates_partial_exact_read_without_retry() {
        let active = AtomicBool::new(true);
        let mut stream = StopAfterProgress(&active);
        let mut io = bounded(&mut stream, &active);
        let error = io.read_exact(&mut [0; 2]).unwrap_err();
        assert_eq!(io.polls, 2);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(matches!(transport_error(error), SendError::Cancelled));
    }

    #[test]
    fn owner_stop_terminates_write_all_without_retry() {
        let active = AtomicBool::new(true);
        let mut stream = StopAfterProgress(&active);
        let mut io = bounded(&mut stream, &active);
        let error = io.write_all(&[1, 2]).unwrap_err();
        assert_eq!(io.polls, 2);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(matches!(wire_error(error.into()), SendError::Cancelled));
    }

    struct InterruptThen {
        attempts: u8,
        final_error: Option<io::ErrorKind>,
    }

    impl InterruptThen {
        fn progress(&mut self, len: usize) -> io::Result<usize> {
            self.attempts += 1;
            if self.attempts == 1 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.final_error {
                Some(kind) => Err(kind.into()),
                None => Ok(len),
            }
        }
    }

    impl Read for InterruptThen {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.progress(bytes.len())
        }
    }

    impl Write for InterruptThen {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.progress(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn genuine_interrupted_retries_and_transport_errors_are_not_owner_stop() {
        let active = AtomicBool::new(true);
        for final_error in [None, Some(io::ErrorKind::ConnectionAborted)] {
            let mut reader = InterruptThen {
                attempts: 0,
                final_error,
            };
            let mut writer = InterruptThen {
                attempts: 0,
                final_error,
            };
            let mut read = bounded(&mut reader, &active);
            let mut write = bounded(&mut writer, &active);
            let read_result = read.read_exact(&mut [0; 2]);
            let write_result = write.write_all(&[1, 2]);
            assert_eq!((read.polls, write.polls), (2, 2));
            if let Some(kind) = final_error {
                assert!(matches!(transport_error(read_result.unwrap_err()),
                    SendError::Io(error) if error.kind() == kind));
                assert!(matches!(wire_error(write_result.unwrap_err().into()),
                    SendError::Core(opendrop_core::Error::Io(error)) if error.kind() == kind));
            } else {
                read_result.unwrap();
                write_result.unwrap();
            }
        }
    }

    #[test]
    fn end_attempt_failure_is_uncertain_but_stop_before_end_is_cancelled() {
        let active = AtomicBool::new(false);
        let mut stream = StopAfterProgress(&active);
        assert!(matches!(
            finish_with_receipt(&active, || panic!("End attempted after a known stop")),
            Err::<(), _>(SendError::Cancelled)
        ));

        active.store(true, Ordering::Release);
        let mut io = bounded(&mut stream, &active);
        assert!(matches!(
            finish_with_receipt(&active, || io.write_all(&[1, 2]).map_err(transport_error)),
            Err::<(), _>(SendError::UncertainCompletion)
        ));
        assert_eq!(io.polls, 2);
    }

    #[test]
    fn cancelled_transport_does_not_read_any_more_bytes() {
        let live = AtomicBool::new(false);
        let mut underlying = io::Cursor::new(b"secret".to_vec());
        let mut guarded = DeadlineIo {
            inner: &mut underlying,
            deadline: deadline(Duration::from_secs(1)).unwrap(),
            active: &live,
        };
        assert_eq!(
            guarded.read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(underlying.position(), 0);
    }
}
