//! OpenDrop shared identity, security policy, durable journal, and S1 transfer
//! contracts. No native consent issuer, app transport, or OS file adapter yet.

#[cfg(all(feature = "hosted-guest-fixture", not(debug_assertions)))]
compile_error!("hosted-guest-fixture owner-action simulation is forbidden in release builds");

pub mod authorization;
pub mod guest;
pub mod guest_recovery;
pub mod guest_tls;
pub mod identity;
pub mod identity_profile;
pub mod journal;
#[cfg(all(target_os = "linux", feature = "linux-qt-consent"))]
pub mod linux_one_time;
pub mod nearby;
pub mod policy;
pub mod receiver;
#[cfg(windows)]
pub(crate) mod windows_cng;
#[cfg(test)]
mod windows_nearby_policy;
pub mod wire;

#[cfg(test)]
mod durable_receipts_tests;
#[cfg(any(
    test,
    all(
        windows,
        target_arch = "x86_64",
        feature = "windows-enrollment-product"
    )
))]
mod windows_enrollment_boundary;
#[cfg(all(
    windows,
    target_arch = "x86_64",
    feature = "windows-enrollment-product"
))]
mod windows_enrollment_product;
#[cfg(any(windows, test))]
pub(crate) mod windows_identity_enrollment;
#[cfg(all(
    feature = "windows-enrollment-product",
    not(all(windows, target_arch = "x86_64"))
))]
compile_error!("Windows enrollment product requires native Windows x64");

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("peer identity changed or revoked")]
    PeerUntrusted,
    #[error("authenticated session or offer consent required")]
    Unauthorized,
    #[error("transfer ID reused for different peer or content")]
    DuplicateIdConflict,
    #[error("invalid transaction state")]
    InvalidState,
    #[error("destination publication failed: {0}")]
    Publication(String),
    #[error("local journal I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal database error: {0}")]
    Database(#[from] rusqlite::Error),
}
