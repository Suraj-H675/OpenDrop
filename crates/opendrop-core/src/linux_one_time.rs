//! Explicit one-time guest signing identity. There are NO identity files.
//! Generate with the OS CSPRNG on every process start; never auto-replace
//! an expected missing or locked protected installation identity.
//!
//! The private EC scalar remains accessible within this process (not HSM
//! nonextractable). That is a disclosed limitation of RAM-only sharing.
use crate::guest::P256Spki;
use crate::guest_tls::{LocalGuestIdentity, NativeP256Signer};
use crate::identity::DeviceId;
use crate::Error;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

struct VolatileP256Signer {
    signing: EcdsaKeyPair,
    spki: P256Spki,
}

impl std::fmt::Debug for VolatileP256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenDrop one-time OS-CSPRNG P256 RAM-only signer [secret redacted]")
    }
}

impl NativeP256Signer for VolatileP256Signer {
    fn canonical_public_spki_der(&self) -> Result<Vec<u8>, Error> {
        Ok(self.spki.as_der().to_vec())
    }
    fn sign_ecdsa_p256_sha256_der(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.signing
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| Error::Unauthorized)
    }
}

/// Generate a signing identity with no continuity, trust or receive authority.
/// This primitive never touches a profile, sends content, or makes an owner choice.
/// A product mode must independently qualify its requested profile. The one-time
/// sender requires the verified empty directory below, not this primitive alone.
pub fn generate_volatile_signing_identity() -> Result<LocalGuestIdentity, Error> {
    let rng = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::Unauthorized)?;
    // The generated PKCS8 document exists only in-process, never as a file,
    // environment variable, or command-line argument.
    let signing =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), &rng)
            .map_err(|_| Error::Unauthorized)?;
    let point = signing.public_key().as_ref();
    if point.len() != 65 || point[0] != 4 {
        return Err(Error::Unauthorized);
    }
    let mut der = Vec::with_capacity(91);
    der.extend_from_slice(&SPKI_PREFIX);
    der.extend_from_slice(point);
    let spki = P256Spki::from_canonical_der(&der)?;
    let digest = Sha256::digest(spki.as_der());
    let id = digest[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let device_id = DeviceId::parse(&id)?;
    LocalGuestIdentity::from_platform_signer(
        device_id,
        Arc::new(VolatileP256Signer { signing, spki }),
    )
}

/// Start explicit one-time guest mode only against an existing, owner-private,
/// empty directory. The caller must have positively selected a new guest
/// profile rather than interpreting a locked persistent key as a fallback.
/// Check the directory by descriptor, never follow or reopen its display path.
pub fn for_explicit_new_root(
    root: &std::fs::File,
    expected: crate::identity_profile::ExpectedProtectedIdentity,
) -> Result<LocalGuestIdentity, Error> {
    use crate::identity_profile::{authorize_identity_profile, IdentityProfile};
    use std::os::unix::fs::MetadataExt as _;
    authorize_identity_profile(IdentityProfile::OneTimeVerifiedGuest, expected, true)?;
    let meta = root.metadata()?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(Error::Unauthorized);
    }
    for entry in rustix::fs::Dir::read_from(root).map_err(std::io::Error::from)? {
        let entry = entry.map_err(std::io::Error::from)?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            return Err(Error::Unauthorized);
        }
    }
    generate_volatile_signing_identity()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_profile::ExpectedProtectedIdentity::{
        ExistingProtectedIdentity as Existing, NewInstallationNoProtectedIdentity as New,
    };
    use std::fs::{self, File, Permissions};
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn fresh_guest_keys_differ_but_no_state_is_written_to_the_empty_profile() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let root = File::open(dir.path()).unwrap();
        let first = for_explicit_new_root(&root, New).unwrap();
        let second = for_explicit_new_root(&root, New).unwrap();
        assert_ne!(first.public_key(), second.public_key());
        assert_ne!(first.device_id(), second.device_id());
        assert_eq!(first.public_key().as_der().len(), 91);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn an_expected_protected_identity_or_unclean_root_never_becomes_one_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = File::open(dir.path()).unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        assert!(for_explicit_new_root(&root, Existing).is_err());
        fs::set_permissions(dir.path(), Permissions::from_mode(0o750)).unwrap();
        assert!(for_explicit_new_root(&root, New).is_err());
        fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join(".stale-session");
        fs::write(&file, b"keep this").unwrap();
        assert!(for_explicit_new_root(&root, New).is_err());
        assert!(for_explicit_new_root(&File::open(&file).unwrap(), New).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"keep this");
    }
}
