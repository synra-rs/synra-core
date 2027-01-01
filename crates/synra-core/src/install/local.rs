//! Local and received archives share extraction, verification and review.
use std::path::Path;

use synra_plugin_host::{Backend, verify::HostFacts};
use synra_plugin_ui::artifact::{ArchiveLimits, UnpackError, unpack_checked};
use synra_store::SynraDb;

use super::{InstallRefusal, ReviewedPackage, intent::Origin, review::review_directory};
use crate::transfer::ObjectDigest;

/// A local archive or a transfer bound to the sender's length and digest.
#[derive(Clone, Copy)]
pub enum PackageSource<'a> {
    /// A file chosen directly by the user.
    Local(&'a Path),
    /// Interactive local install. The host must display the previous and proposed
    /// versions, require confirmation, and exclude runtime dispatch during commit.
    Manual(&'a Path),
    /// A completed transfer. Verify its exact contents before parsing ZIP metadata.
    Received {
        /// Local file saved by the transfer service.
        path: &'a Path,
        /// Expected encoded archive size.
        size: u64,
        /// Integrity string announced by the paired peer.
        digest: &'a str,
    },
}

impl PackageSource<'_> {
    /// Verify a package in an empty private directory owned and reclaimed by the caller.
    /// No guest is executed and no authority is granted.
    ///
    /// # Errors
    /// Rejects changed transfers, invalid archives and publisher changes. Only
    /// [Self::Manual] allows overwriting the same version or restoring an older one.
    pub fn review(
        self,
        db: &SynraDb,
        backend: &Backend,
        scratch: &Path,
        now_ms: i64,
        facts: HostFacts,
    ) -> Result<ReviewedPackage, InstallRefusal> {
        let path = match self {
            Self::Local(path) | Self::Manual(path) | Self::Received { path, .. } => path,
        };
        unpack_checked(
            path,
            scratch,
            ArchiveLimits::package(),
            |bytes| match self {
                Self::Local(_) | Self::Manual(_) => true,
                Self::Received { size, digest, .. } => {
                    bytes.len() as u64 == size
                        && ObjectDigest::of(bytes).as_sri().to_string() == digest
                }
            },
        )
        .map_err(|error| {
            let stage = if matches!(error, UnpackError::Integrity) {
                "integrity"
            } else {
                "archive"
            };
            InstallRefusal::new(stage, error.to_string())
        })?;
        let origin = match self {
            Self::Manual(_) => Origin::Manual(path),
            _ => Origin::Local(path),
        };
        review_directory(db, backend, scratch, origin, now_ms, facts)
    }
}

/// Review a local archive in a caller-owned private scratch directory.
///
/// # Errors
/// See [PackageSource::review].
pub fn review_package(
    db: &SynraDb,
    backend: &Backend,
    archive: &Path,
    scratch: &Path,
    now_ms: i64,
    facts: HostFacts,
) -> Result<ReviewedPackage, InstallRefusal> {
    PackageSource::Local(archive).review(db, backend, scratch, now_ms, facts)
}
