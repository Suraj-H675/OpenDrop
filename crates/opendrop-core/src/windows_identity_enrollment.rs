//! Shared Windows enrollment transitions. The OS-owned lease and package
//! settings adapter must be qualified separately before product activation.
use crate::{
    guest::{GuestSpkiFingerprint, P256Spki},
    identity::DeviceId,
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Provider {
    Software,
    AlternateTpm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) fingerprint: GuestSpkiFingerprint,
    pub(crate) device_id: DeviceId,
}

impl Identity {
    pub(crate) fn from_spki(spki: &P256Spki) -> Self {
        Self {
            fingerprint: spki.fingerprint(),
            device_id: device_id_from_spki(spki),
        }
    }
}

/// Stable S1 public-key-derived Windows DeviceId. Shared with CNG.
pub(crate) fn device_id_from_spki(spki: &P256Spki) -> DeviceId {
    let mut hash = Sha256::new();
    hash.update(b"OpenDrop/S1/WindowsDeviceId/v1\0");
    hash.update(spki.as_der());
    let hex = hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // The fixed 16-byte digest prefix always yields 32 lower-case hex digits.
    DeviceId::parse(&hex).expect("canonical S1 DeviceId")
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Marker {
    Absent,
    Malformed,
    Pending {
        nonce: [u8; 16],
        provider: Provider,
    },
    Ready {
        nonce: [u8; 16],
        provider: Provider,
        identity: Identity,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Presence {
    Absent,
    Present(P256Spki),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    WrongPackage,
    Busy,
    Fenced,
    Refused,
    Store,
    Key,
    Mismatch,
    Uncertain,
}

pub(crate) trait Backend {
    // Future adapter must establish exact installed product package identity,
    // not a caller-provided path, UI boolean or QA identity.
    fn product_admitted(&mut self) -> bool;
    // Lease models a user+package-scoped process-spanning exclusive owner.
    // Actual OS lease implementation is deliberately outside this test slice.
    type Lease;
    fn claim(&mut self) -> Result<Self::Lease, Fault>;
    fn current(&self, lease: &Self::Lease) -> bool;
    fn read_marker(&mut self, lease: &Self::Lease) -> Result<Marker, Fault>;
    // Replace one atomic composite record only under the same owner with the
    // exact previous record. Readback remains a separate required operation.
    fn replace_marker(
        &mut self,
        lease: &Self::Lease,
        previous: &Marker,
        next: &Marker,
    ) -> Result<(), Fault>;
    // Exact fixed-name read-only lookup; unknown/locked/unavailable is Err,
    // never Absent. Present exposes only canonical public key, no signing.
    fn lookup(&mut self, lease: &Self::Lease, provider: Provider) -> Result<Presence, Fault>;
    fn fresh_nonce(&mut self, lease: &Self::Lease) -> Result<[u8; 16], Fault>;
    // Exact fixed software name; exclusive create/no overwrite. Result only
    // after non-exportable policy and fresh signature proof.
    fn create_verified_software(&mut self, lease: &Self::Lease) -> Result<P256Spki, Fault>;
    // Adapter must compare the held key's exact SPKI BEFORE signing, then
    // perform independent fresh proof; no generic signing API.
    fn verify_expected_software(
        &mut self,
        lease: &Self::Lease,
        expected: &P256Spki,
    ) -> Result<P256Spki, Fault>;
}

fn step<B: Backend, T>(
    backend: &mut B,
    lease: &B::Lease,
    action: impl FnOnce(&mut B, &B::Lease) -> Result<T, Fault>,
) -> Result<T, Fault> {
    if !backend.current(lease) {
        return Err(Fault::Fenced);
    }
    let result = action(backend, lease);
    if !backend.current(lease) {
        return Err(Fault::Fenced);
    }
    result
}

fn require_absent<B: Backend>(backend: &mut B, lease: &B::Lease) -> Result<(), Fault> {
    for provider in [Provider::Software, Provider::AlternateTpm] {
        if step(backend, lease, |b, l| b.lookup(l, provider))? != Presence::Absent {
            return Err(Fault::Refused);
        }
    }
    Ok(())
}
pub(crate) fn create<B: Backend>(backend: &mut B) -> Result<Identity, Fault> {
    if !backend.product_admitted() {
        return Err(Fault::WrongPackage);
    }
    let lease = backend.claim()?;
    if step(backend, &lease, B::read_marker)? != Marker::Absent {
        return Err(Fault::Refused);
    }
    require_absent(backend, &lease)?;
    let nonce = step(backend, &lease, B::fresh_nonce)?;
    if nonce == [0; 16] {
        return Err(Fault::Refused);
    }
    let pending = Marker::Pending {
        nonce,
        provider: Provider::Software,
    };
    step(backend, &lease, |b, l| {
        b.replace_marker(l, &Marker::Absent, &pending)
    })?;
    if step(backend, &lease, B::read_marker)? != pending {
        return Err(Fault::Mismatch);
    }
    // Once provision is attempted, failure may leave a finalized key. Never
    // roll back the marker or retry creation automatically.
    let key = step(backend, &lease, B::create_verified_software).map_err(|_| Fault::Uncertain)?;
    let identity = Identity::from_spki(&key);
    let ready = Marker::Ready {
        nonce,
        provider: Provider::Software,
        identity: identity.clone(),
    };
    step(backend, &lease, |b, l| {
        b.replace_marker(l, &pending, &ready)
    })
    .map_err(|_| Fault::Uncertain)?;
    if step(backend, &lease, B::read_marker).map_err(|_| Fault::Uncertain)? != ready {
        return Err(Fault::Uncertain);
    }
    Ok(identity)
}

pub(crate) fn verify<B: Backend>(backend: &mut B) -> Result<Identity, Fault> {
    if !backend.product_admitted() {
        return Err(Fault::WrongPackage);
    }
    let lease = backend.claim()?;
    let marker = step(backend, &lease, B::read_marker)?;
    verify_ready(backend, &lease, marker)
}

fn verify_ready<B: Backend>(
    backend: &mut B,
    lease: &B::Lease,
    marker: Marker,
) -> Result<Identity, Fault> {
    let Marker::Ready {
        nonce,
        provider: Provider::Software,
        identity,
    } = marker
    else {
        return Err(Fault::Refused);
    };
    if nonce == [0; 16] {
        return Err(Fault::Refused);
    }
    let Presence::Present(expected) = step(backend, lease, |b, l| b.lookup(l, Provider::Software))?
    else {
        return Err(Fault::Refused);
    };
    if Identity::from_spki(&expected) != identity {
        return Err(Fault::Mismatch);
    }
    if step(backend, lease, |b, l| b.lookup(l, Provider::AlternateTpm))? != Presence::Absent {
        return Err(Fault::Refused);
    }
    let verified = step(backend, lease, |b, l| {
        b.verify_expected_software(l, &expected)
    })?;
    if verified != expected {
        return Err(Fault::Mismatch);
    }
    Ok(identity)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentStatus {
    NeedsSetup,
    Ready(Identity),
}

/// Advisory only: an explicit setup action must recheck all state via create.
pub(crate) fn status<B: Backend>(backend: &mut B) -> Result<EnrollmentStatus, Fault> {
    if !backend.product_admitted() {
        return Err(Fault::WrongPackage);
    }
    let lease = backend.claim()?;
    match step(backend, &lease, B::read_marker)? {
        Marker::Absent => {
            require_absent(backend, &lease)?;
            Ok(EnrollmentStatus::NeedsSetup)
        }
        marker @ Marker::Ready { .. } => {
            verify_ready(backend, &lease, marker).map(EnrollmentStatus::Ready)
        }
        Marker::Malformed | Marker::Pending { .. } => Err(Fault::Refused),
    }
}

/// The actual held CNG key's public identity must match before creating
/// a signing-capable object or starting a proof.
pub(crate) fn prove_expected_public_key<T>(
    actual: &P256Spki,
    expected: &P256Spki,
    proof: impl FnOnce() -> Result<T, crate::Error>,
) -> Result<T, crate::Error> {
    if actual != expected {
        return Err(crate::Error::Unauthorized);
    }
    proof()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, rc::Rc};

    fn spki(marker: u8) -> P256Spki {
        let mut der = [marker; 91];
        der[..27].copy_from_slice(&[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0, 4,
        ]);
        P256Spki::from_canonical_der(&der).unwrap()
    }

    struct Lease {
        busy: Rc<Cell<bool>>,
        live: Rc<Cell<bool>>,
    }
    impl Drop for Lease {
        fn drop(&mut self) {
            self.busy.set(false);
            self.live.set(false);
        }
    }

    struct Fake {
        admitted: bool,
        busy: Rc<Cell<bool>>,
        live: Rc<Cell<bool>>,
        marker: Marker,
        software: Result<Presence, Fault>,
        alternate: Result<Presence, Fault>,
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        lose: Option<&'static str>,
        changed_proof: bool,
        read_override: Option<(&'static str, Marker)>,
        nonce: [u8; 16],
    }

    impl Fake {
        fn new() -> Self {
            Self {
                admitted: true,
                busy: Rc::new(Cell::new(false)),
                live: Rc::new(Cell::new(false)),
                marker: Marker::Absent,
                software: Ok(Presence::Absent),
                alternate: Ok(Presence::Absent),
                calls: vec![],
                fail: None,
                lose: None,
                changed_proof: false,
                read_override: None,
                nonce: [7; 16],
            }
        }
        fn call(&mut self, name: &'static str) -> Result<(), Fault> {
            self.calls.push(name);
            if self.lose == Some(name) {
                self.live.set(false);
            }
            if self.fail == Some(name) {
                return Err(Fault::Store);
            }
            Ok(())
        }
        fn ready() -> Self {
            let mut fake = Self::new();
            let key = spki(1);
            fake.software = Ok(Presence::Present(key.clone()));
            fake.marker = Marker::Ready {
                nonce: [7; 16],
                provider: Provider::Software,
                identity: Identity::from_spki(&key),
            };
            fake
        }
        fn no_mutation(&self) {
            assert!(!self.calls.contains(&"pending"));
            assert!(!self.calls.contains(&"ready"));
            assert!(!self.calls.contains(&"create"));
            assert!(!self.calls.contains(&"sign"));
        }
    }

    impl Backend for Fake {
        type Lease = Lease;
        fn product_admitted(&mut self) -> bool {
            self.calls.push("scope");
            self.admitted
        }
        fn claim(&mut self) -> Result<Lease, Fault> {
            self.calls.push("claim");
            if self.busy.replace(true) {
                return Err(Fault::Busy);
            }
            self.live.set(true);
            Ok(Lease {
                busy: self.busy.clone(),
                live: self.live.clone(),
            })
        }
        fn current(&self, lease: &Lease) -> bool {
            Rc::ptr_eq(&self.live, &lease.live) && self.live.get()
        }
        fn read_marker(&mut self, _: &Lease) -> Result<Marker, Fault> {
            let name = match self.marker {
                Marker::Absent => "read_absent",
                Marker::Pending { .. } => "read_pending",
                Marker::Ready { .. } => "read_ready",
                Marker::Malformed => "read_malformed",
            };
            self.call(name)?;
            Ok(self
                .read_override
                .as_ref()
                .filter(|(stage, _)| *stage == name)
                .map_or_else(|| self.marker.clone(), |(_, marker)| marker.clone()))
        }
        fn replace_marker(
            &mut self,
            _: &Lease,
            previous: &Marker,
            next: &Marker,
        ) -> Result<(), Fault> {
            assert_eq!(&self.marker, previous);
            let name = match next {
                Marker::Pending { .. } => "pending",
                Marker::Ready { .. } => "ready",
                _ => panic!("no repair or deletion"),
            };
            self.call(name)?;
            self.marker = next.clone();
            Ok(())
        }
        fn lookup(&mut self, _: &Lease, provider: Provider) -> Result<Presence, Fault> {
            match provider {
                Provider::Software => {
                    self.call("software")?;
                    self.software.clone()
                }
                Provider::AlternateTpm => {
                    self.call("alternate")?;
                    self.alternate.clone()
                }
            }
        }
        fn fresh_nonce(&mut self, _: &Lease) -> Result<[u8; 16], Fault> {
            self.call("nonce")?;
            Ok(self.nonce)
        }
        fn create_verified_software(&mut self, _: &Lease) -> Result<P256Spki, Fault> {
            assert_eq!(self.software, Ok(Presence::Absent));
            assert!(matches!(self.marker, Marker::Pending { .. }));
            self.calls.push("create");
            // Fake finalized key may exist even if the proof fails.
            let key = spki(1);
            self.software = Ok(Presence::Present(key.clone()));
            if self.lose == Some("create") {
                self.live.set(false);
            }
            if self.fail == Some("create") {
                return Err(Fault::Key);
            }
            Ok(key)
        }
        fn verify_expected_software(
            &mut self,
            _: &Lease,
            expected: &P256Spki,
        ) -> Result<P256Spki, Fault> {
            assert_eq!(self.software, Ok(Presence::Present(expected.clone())));
            self.call("sign")?;
            Ok(if self.changed_proof {
                spki(2)
            } else {
                expected.clone()
            })
        }
    }

    #[test]
    fn explicit_creation_commits_pending_before_key_and_ready_after_proof() {
        let mut b = Fake::new();
        let identity = create(&mut b).unwrap();
        assert_eq!(identity, Identity::from_spki(&spki(1)));
        assert_eq!(
            b.marker,
            Marker::Ready {
                nonce: [7; 16],
                provider: Provider::Software,
                identity
            }
        );
        assert_eq!(
            b.calls,
            [
                "scope",
                "claim",
                "read_absent",
                "software",
                "alternate",
                "nonce",
                "pending",
                "read_pending",
                "create",
                "ready",
                "read_ready"
            ]
        );
        assert!(!b.busy.get());
    }

    #[test]
    fn wrong_scope_and_competing_owner_never_access_marker_or_key() {
        let mut b = Fake::new();
        b.admitted = false;
        assert_eq!(create(&mut b), Err(Fault::WrongPackage));
        assert_eq!(b.calls, ["scope"]);
        b.calls.clear();
        assert_eq!(verify(&mut b), Err(Fault::WrongPackage));
        assert_eq!(b.calls, ["scope"]);
        b.admitted = true;
        b.calls.clear();
        let claim = b.claim().unwrap();
        assert_eq!(create(&mut b), Err(Fault::Busy));
        assert!(b.busy.get());
        assert_eq!(b.calls, ["claim", "scope", "claim"]);
        drop(claim);
        assert!(!b.busy.get());
    }

    #[test]
    fn known_or_unknown_key_in_either_provider_refuses_new_identity() {
        for provider in [Provider::Software, Provider::AlternateTpm] {
            for presence in [Ok(Presence::Present(spki(2))), Err(Fault::Key)] {
                let mut b = Fake::new();
                match provider {
                    Provider::Software => b.software = presence,
                    Provider::AlternateTpm => b.alternate = presence,
                }
                assert!(create(&mut b).is_err());
                b.no_mutation();
                assert_eq!(b.marker, Marker::Absent);
            }
        }
    }

    #[test]
    fn malformed_pending_or_ready_marker_never_provisions() {
        for marker in [
            Marker::Malformed,
            Marker::Pending {
                nonce: [7; 16],
                provider: Provider::Software,
            },
            Fake::ready().marker,
        ] {
            let mut b = Fake::new();
            b.marker = marker.clone();
            assert!(create(&mut b).is_err());
            assert_eq!(b.marker, marker);
            b.no_mutation();
            assert_eq!(
                b.calls,
                [
                    "scope",
                    "claim",
                    match marker {
                        Marker::Malformed => "read_malformed",
                        Marker::Pending { .. } => "read_pending",
                        _ => "read_ready",
                    }
                ]
            );
        }
    }

    #[test]
    fn pending_write_or_readback_failure_never_calls_create() {
        for stage in ["pending", "read_pending"] {
            let mut b = Fake::new();
            b.fail = Some(stage);
            assert!(create(&mut b).is_err());
            assert!(!b.calls.contains(&"create"));
            assert_eq!(b.software, Ok(Presence::Absent));
            if stage == "pending" {
                assert_eq!(b.marker, Marker::Absent);
            } else {
                assert!(matches!(b.marker, Marker::Pending { .. }));
            }
        }
    }

    #[test]
    fn finalized_key_without_ready_receipt_is_uncertain_and_never_recreated() {
        for stage in ["create", "ready", "read_ready"] {
            let mut b = Fake::new();
            b.fail = Some(stage);
            assert_eq!(create(&mut b), Err(Fault::Uncertain));
            assert!(matches!(b.software, Ok(Presence::Present(_))));
            assert!(matches!(
                b.marker,
                Marker::Pending { .. } | Marker::Ready { .. }
            ));
            b.calls.clear();
            b.fail = None;
            assert!(create(&mut b).is_err());
            b.no_mutation();
        }
    }

    #[test]
    fn lost_fence_refuses_subsequent_steps_and_preserves_uncertainty() {
        for stage in [
            "read_absent",
            "software",
            "alternate",
            "nonce",
            "pending",
            "read_pending",
            "create",
            "ready",
            "read_ready",
        ] {
            let mut b = Fake::new();
            b.lose = Some(stage);
            assert_eq!(
                create(&mut b),
                Err(if ["create", "ready", "read_ready"].contains(&stage) {
                    Fault::Uncertain
                } else {
                    Fault::Fenced
                })
            );
            assert_eq!(b.calls.last(), Some(&stage));
            assert!(!b.busy.get());
            if ["create", "ready", "read_ready"].contains(&stage) {
                assert!(matches!(b.software, Ok(Presence::Present(_))));
            }
        }
    }

    #[test]
    fn ready_reopens_only_exact_expected_identity_without_mutating_state() {
        let mut b = Fake::ready();
        let old = b.marker.clone();
        assert_eq!(verify(&mut b), Ok(Identity::from_spki(&spki(1))));
        assert_eq!(b.marker, old);
        assert_eq!(
            b.calls,
            [
                "scope",
                "claim",
                "read_ready",
                "software",
                "alternate",
                "sign"
            ]
        );
    }

    #[test]
    fn ready_missing_unknown_changed_or_competing_provider_refuses_before_sign() {
        for presence in [
            Ok(Presence::Absent),
            Err(Fault::Key),
            Ok(Presence::Present(spki(2))),
        ] {
            let mut b = Fake::ready();
            b.software = presence;
            assert!(verify(&mut b).is_err());
            b.no_mutation();
        }
        for presence in [Ok(Presence::Present(spki(2))), Err(Fault::Key)] {
            let mut b = Fake::ready();
            b.alternate = presence;
            assert!(verify(&mut b).is_err());
            b.no_mutation();
        }
    }

    #[test]
    fn wrong_provider_device_id_or_unproven_marker_refuses_before_sign() {
        for marker in [
            Marker::Absent,
            Marker::Malformed,
            Marker::Pending {
                nonce: [7; 16],
                provider: Provider::Software,
            },
            Marker::Ready {
                nonce: [7; 16],
                provider: Provider::AlternateTpm,
                identity: Identity::from_spki(&spki(1)),
            },
            Marker::Ready {
                nonce: [7; 16],
                provider: Provider::Software,
                identity: Identity {
                    fingerprint: spki(1).fingerprint(),
                    device_id: Identity::from_spki(&spki(2)).device_id,
                },
            },
        ] {
            let mut b = Fake::ready();
            b.marker = marker;
            assert!(verify(&mut b).is_err());
            b.no_mutation();
        }
    }

    #[test]
    fn proof_change_or_fence_loss_during_sign_never_returns_identity() {
        let mut b = Fake::ready();
        b.changed_proof = true;
        assert_eq!(verify(&mut b), Err(Fault::Mismatch));
        let mut b = Fake::ready();
        b.lose = Some("sign");
        assert_eq!(verify(&mut b), Err(Fault::Fenced));
        assert_eq!(b.calls.last(), Some(&"sign"));
    }

    #[test]
    fn successful_but_changed_marker_readback_never_returns_identity() {
        for marker in [
            Marker::Pending {
                nonce: [8; 16],
                provider: Provider::Software,
            },
            Marker::Pending {
                nonce: [7; 16],
                provider: Provider::AlternateTpm,
            },
            Marker::Absent,
        ] {
            let mut b = Fake::new();
            b.read_override = Some(("read_pending", marker));
            assert_eq!(create(&mut b), Err(Fault::Mismatch));
            assert_eq!(b.calls.last(), Some(&"read_pending"));
            assert_eq!(b.software, Ok(Presence::Absent));
        }
        for marker in [
            Marker::Ready {
                nonce: [8; 16],
                provider: Provider::Software,
                identity: Identity::from_spki(&spki(1)),
            },
            Marker::Ready {
                nonce: [7; 16],
                provider: Provider::AlternateTpm,
                identity: Identity::from_spki(&spki(1)),
            },
            Marker::Ready {
                nonce: [7; 16],
                provider: Provider::Software,
                identity: Identity::from_spki(&spki(2)),
            },
            Marker::Absent,
        ] {
            let mut b = Fake::new();
            b.read_override = Some(("read_ready", marker));
            assert_eq!(create(&mut b), Err(Fault::Uncertain));
            assert_eq!(b.calls.last(), Some(&"read_ready"));
            assert!(matches!(b.software, Ok(Presence::Present(_))));
            b.calls.clear();
            assert_eq!(create(&mut b), Err(Fault::Refused));
            b.no_mutation();
        }
    }

    #[test]
    fn zero_nonce_refuses_create_and_verify_before_mutation() {
        let mut b = Fake::new();
        b.nonce = [0; 16];
        assert_eq!(create(&mut b), Err(Fault::Refused));
        b.no_mutation();
        assert_eq!(b.marker, Marker::Absent);
        let mut b = Fake::ready();
        b.marker = Marker::Ready {
            nonce: [0; 16],
            provider: Provider::Software,
            identity: Identity::from_spki(&spki(1)),
        };
        assert_eq!(verify(&mut b), Err(Fault::Refused));
        b.no_mutation();
        assert_eq!(b.calls.last(), Some(&"read_ready"));
    }

    #[test]
    fn ready_fence_loss_before_sign_refuses_without_signing() {
        for stage in ["read_ready", "software", "alternate"] {
            let mut b = Fake::ready();
            b.lose = Some(stage);
            assert_eq!(verify(&mut b), Err(Fault::Fenced));
            assert_eq!(b.calls.last(), Some(&stage));
            b.no_mutation();
        }
    }

    #[test]
    fn status_needs_setup_only_after_both_absences_under_one_lease() {
        let mut b = Fake::new();
        assert_eq!(status(&mut b), Ok(EnrollmentStatus::NeedsSetup));
        assert_eq!(
            b.calls,
            ["scope", "claim", "read_absent", "software", "alternate"]
        );
        assert_eq!(b.marker, Marker::Absent);
        b.no_mutation();
        assert!(!b.busy.get());
    }

    #[test]
    fn status_wrong_scope_busy_or_unproven_marker_never_probes_keys() {
        let mut b = Fake::new();
        b.admitted = false;
        assert_eq!(status(&mut b), Err(Fault::WrongPackage));
        assert_eq!(b.calls, ["scope"]);
        b.admitted = true;
        b.calls.clear();
        let lease = b.claim().unwrap();
        assert_eq!(status(&mut b), Err(Fault::Busy));
        assert_eq!(b.calls, ["claim", "scope", "claim"]);
        drop(lease);
        for marker in [
            Marker::Malformed,
            Marker::Pending {
                nonce: [7; 16],
                provider: Provider::Software,
            },
        ] {
            let mut b = Fake::new();
            b.marker = marker;
            assert_eq!(status(&mut b), Err(Fault::Refused));
            assert_eq!(b.calls.len(), 3);
            assert!(!b.calls.contains(&"software"));
            b.no_mutation();
        }
    }

    #[test]
    fn status_unknown_or_existing_key_in_either_provider_is_not_setup() {
        for provider in [Provider::Software, Provider::AlternateTpm] {
            for presence in [Ok(Presence::Present(spki(2))), Err(Fault::Key)] {
                let mut b = Fake::new();
                let expected = if presence.is_err() {
                    Fault::Key
                } else {
                    Fault::Refused
                };
                match provider {
                    Provider::Software => b.software = presence,
                    Provider::AlternateTpm => b.alternate = presence,
                }
                assert_eq!(status(&mut b), Err(expected));
                assert_eq!(b.marker, Marker::Absent);
                b.no_mutation();
            }
        }
    }

    #[test]
    fn status_ready_proves_exact_key_under_same_lease_without_marker_write() {
        let mut b = Fake::ready();
        let old = b.marker.clone();
        assert_eq!(
            status(&mut b),
            Ok(EnrollmentStatus::Ready(Identity::from_spki(&spki(1))))
        );
        assert_eq!(
            b.calls,
            [
                "scope",
                "claim",
                "read_ready",
                "software",
                "alternate",
                "sign"
            ]
        );
        assert_eq!(b.marker, old);
        assert!(!b.busy.get());
    }

    #[test]
    fn status_ready_mismatch_unknown_or_fence_loss_never_reports_ready() {
        let mut b = Fake::ready();
        b.software = Ok(Presence::Present(spki(2)));
        assert_eq!(status(&mut b), Err(Fault::Mismatch));
        b.no_mutation();
        let mut b = Fake::ready();
        b.alternate = Err(Fault::Key);
        assert_eq!(status(&mut b), Err(Fault::Key));
        b.no_mutation();
        for stage in ["read_absent", "software", "alternate"] {
            let mut b = Fake::new();
            b.lose = Some(stage);
            assert_eq!(status(&mut b), Err(Fault::Fenced));
            assert_eq!(b.calls.last(), Some(&stage));
            b.no_mutation();
        }
        let mut b = Fake::ready();
        b.lose = Some("sign");
        assert_eq!(status(&mut b), Err(Fault::Fenced));
        assert_eq!(b.calls.last(), Some(&"sign"));
    }

    #[test]
    fn setup_status_does_not_authorize_later_creation_after_state_changes() {
        let mut b = Fake::new();
        assert_eq!(status(&mut b), Ok(EnrollmentStatus::NeedsSetup));
        b.calls.clear();
        b.marker = Marker::Pending {
            nonce: [7; 16],
            provider: Provider::Software,
        };
        assert_eq!(create(&mut b), Err(Fault::Refused));
        b.no_mutation();
        let mut b = Fake::new();
        assert_eq!(status(&mut b), Ok(EnrollmentStatus::NeedsSetup));
        b.calls.clear();
        b.software = Ok(Presence::Present(spki(2)));
        assert_eq!(create(&mut b), Err(Fault::Refused));
        b.no_mutation();
    }

    #[test]
    fn held_public_key_mismatch_never_invokes_proof_and_exact_match_invokes_once() {
        let calls = Cell::new(0);
        let expected = spki(1);
        let changed = spki(2);
        assert!(prove_expected_public_key(&changed, &expected, || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .is_err());
        assert_eq!(calls.get(), 0);
        assert!(prove_expected_public_key(&expected, &expected, || {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .is_ok());
        assert_eq!(calls.get(), 1);
        assert!(prove_expected_public_key(&expected, &expected, || {
            calls.set(calls.get() + 1);
            Err::<(), _>(crate::Error::Unauthorized)
        })
        .is_err());
        assert_eq!(calls.get(), 2);
    }
}
