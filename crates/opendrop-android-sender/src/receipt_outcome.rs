//! The peer's authenticated receipt and removal of our local recovery record
//! are different outcomes. Once the peer confirmed the exact file, failure to
//! remove our record cannot turn it into an unconfirmed upload.
use crate::Result;
use opendrop_core::journal::Receipt;

#[derive(Clone, Copy)]
pub(crate) enum ReceiptPath {
    Send,
    Recover,
}

impl ReceiptPath {
    pub(crate) fn finish(
        self,
        authenticated: Result<Receipt>,
        remove_local: impl FnOnce(&str) -> Result<()>,
    ) -> Result<String> {
        let receipt = authenticated?;
        let id = receipt.transfer_id.as_str();
        let status = match (self, remove_local(id).is_ok()) {
            (Self::Send, true) => "OK",
            (Self::Recover, true) => "RECOVERED",
            (Self::Send, false) => "OK_CLEANUP_UNCONFIRMED",
            (Self::Recover, false) => "RECOVERED_CLEANUP_UNCONFIRMED",
        };
        Ok(format!("{status}:{id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SendError;
    use opendrop_core::identity::{KeyFingerprint, Sha256Digest, TransferId};

    const ID: &str = "00112233445566778899aabbccddeeff";

    fn confirmed() -> Receipt {
        Receipt {
            transfer_id: TransferId::parse(ID).unwrap(),
            peer: KeyFingerprint::parse(&"ab".repeat(32)).unwrap(),
            manifest: Sha256Digest::parse(&"cd".repeat(32)).unwrap(),
            bytes: 4,
            sha256: Sha256Digest::parse(&"ef".repeat(32)).unwrap(),
        }
    }

    #[test]
    fn a_failed_local_clear_does_not_reverse_an_authenticated_receipt() {
        for (path, clean, expected) in [
            (ReceiptPath::Send, false, "OK_CLEANUP_UNCONFIRMED"),
            (ReceiptPath::Recover, false, "RECOVERED_CLEANUP_UNCONFIRMED"),
            (ReceiptPath::Send, true, "OK"),
            (ReceiptPath::Recover, true, "RECOVERED"),
        ] {
            let mut calls = 0;
            let result = path.finish(Ok(confirmed()), |actual_id| {
                calls += 1;
                assert_eq!(actual_id, ID);
                if clean {
                    Ok(())
                } else {
                    Err(SendError::Protocol("local cleanup not persisted"))
                }
            });
            assert_eq!(result.unwrap(), format!("{expected}:{ID}"));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn unresolved_rejected_and_cancelled_results_never_clear_or_confirm() {
        for path in [ReceiptPath::Send, ReceiptPath::Recover] {
            for error in [
                SendError::UncertainCompletion,
                SendError::Cancelled,
                SendError::Rejected,
                SendError::Protocol("wrong receipt or peer"),
            ] {
                let initial = std::mem::discriminant(&error);
                let result =
                    path.finish(Err(error), |_| panic!("unverified result must not clear"));
                assert_eq!(std::mem::discriminant(&result.unwrap_err()), initial);
            }
        }
    }
}
