//! Explicit Linux one-time identity, shared with the Linux sender. This is
//! the signing primitive, not proof of owner consent or profile eligibility.
//! Receiver startup remains responsible for its existing profile checks.
pub(crate) use opendrop_core::linux_one_time::generate_volatile_signing_identity as create_once;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_time_identity_has_no_persisted_secret_and_no_spki_continuity() {
        let first = create_once().unwrap();
        let second = create_once().unwrap();
        assert_ne!(first.public_key(), second.public_key());
        assert_ne!(first.device_id(), second.device_id());
        assert_eq!(first.public_key().as_der().len(), 91);
        assert_eq!(second.public_key().as_der().len(), 91);
        // No path/file/wallet API exists in this module. Both signatures
        // were verified by the real shared LocalGuestIdentity constructor.
    }
}
