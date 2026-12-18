//! Portable path policy and bounded extraction for plugin packages.

mod archive;
mod expand;
mod limits;
mod serving;
mod unpack;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod proptests;

pub use expand::{ArchiveLimits, Entry, EntryKind, Expansion, plan};
pub use limits::{
    ArtifactError, MAX_ARCHIVE_BYTES, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_FILE_BYTES,
    MAX_ARTIFACT_PATH_LEN, PathRefusal,
};
pub use serving::{check_package_artifact_path, check_path};
pub use unpack::{UnpackError, unpack, unpack_checked};
