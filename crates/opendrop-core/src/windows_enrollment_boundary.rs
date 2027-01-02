use crate::windows_identity_enrollment::{EnrollmentStatus, Fault};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LeaseCompletion {
    NotClaimed,
    Held,
    Released,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum Report {
    NeedsSetup = 1,
    Ready = 2,
    Busy = 3,
    Blocked = 4,
    Uncertain = 5,
}

// The model result is advisory until the owned OS lease has settled.
pub(super) fn settle(
    result: Result<EnrollmentStatus, Fault>,
    completion: LeaseCompletion,
    poisoned: bool,
) -> Report {
    if poisoned
        || matches!(
            completion,
            LeaseCompletion::Held | LeaseCompletion::Uncertain
        )
    {
        return Report::Uncertain;
    }
    if result.is_ok() && completion != LeaseCompletion::Released {
        return Report::Uncertain;
    }
    match result {
        Ok(EnrollmentStatus::NeedsSetup) => Report::NeedsSetup,
        Ok(EnrollmentStatus::Ready(_)) => Report::Ready,
        Err(Fault::Busy) if completion == LeaseCompletion::NotClaimed => Report::Busy,
        Err(Fault::Busy) => Report::Uncertain,
        Err(Fault::Uncertain | Fault::Fenced) => Report::Uncertain,
        Err(_) => Report::Blocked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest::P256Spki;
    use crate::windows_identity_enrollment::Identity;

    fn ready() -> EnrollmentStatus {
        let mut der = [1; 91];
        der[..27].copy_from_slice(&[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0, 4,
        ]);
        EnrollmentStatus::Ready(Identity::from_spki(
            &P256Spki::from_canonical_der(&der).unwrap(),
        ))
    }

    #[test]
    fn successful_result_requires_checked_release() {
        for result in [EnrollmentStatus::NeedsSetup, ready()] {
            for completion in [
                LeaseCompletion::NotClaimed,
                LeaseCompletion::Held,
                LeaseCompletion::Uncertain,
            ] {
                assert_eq!(
                    settle(Ok(result.clone()), completion, false),
                    Report::Uncertain
                );
            }
        }
    }

    #[test]
    fn poison_overrides_every_result() {
        for completion in [
            LeaseCompletion::NotClaimed,
            LeaseCompletion::Held,
            LeaseCompletion::Released,
            LeaseCompletion::Uncertain,
        ] {
            for result in [
                Ok(ready()),
                Ok(EnrollmentStatus::NeedsSetup),
                Err(Fault::Busy),
                Err(Fault::WrongPackage),
            ] {
                assert_eq!(settle(result, completion, true), Report::Uncertain);
            }
        }
    }

    #[test]
    fn checked_release_keeps_exact_advisory_result() {
        assert_eq!(
            settle(Ok(ready()), LeaseCompletion::Released, false),
            Report::Ready
        );
        assert_eq!(
            settle(
                Ok(EnrollmentStatus::NeedsSetup),
                LeaseCompletion::Released,
                false
            ),
            Report::NeedsSetup
        );
        assert_eq!(
            settle(Err(Fault::Mismatch), LeaseCompletion::Released, false),
            Report::Blocked
        );
        assert_eq!(
            settle(Err(Fault::Uncertain), LeaseCompletion::Released, false),
            Report::Uncertain
        );
    }

    #[test]
    fn preclaim_refusal_and_busy_remain_distinct() {
        assert_eq!(
            settle(Err(Fault::WrongPackage), LeaseCompletion::NotClaimed, false),
            Report::Blocked
        );
        assert_eq!(
            settle(Err(Fault::Busy), LeaseCompletion::NotClaimed, false),
            Report::Busy
        );
        assert_eq!(
            settle(Err(Fault::Busy), LeaseCompletion::Released, false),
            Report::Uncertain
        );
        assert_eq!(
            settle(Err(Fault::Busy), LeaseCompletion::Held, false),
            Report::Uncertain
        );
        assert_eq!(
            settle(Err(Fault::Store), LeaseCompletion::Uncertain, false),
            Report::Uncertain
        );
    }
}
