//! Size ceilings and package extraction errors.

use serde::{Deserialize, Serialize};

/// Maximum encoded size of a plugin component.
pub const MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum expanded package size.
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

/// The most bytes one file may be.
///
/// The same as the total, because the two bounds are about different attacks: a bundle of one enormous file is
/// caught by the total, and a bundle of many files is caught by the count. A per-file bound would be a third number
/// to keep in step with the other two.
pub const MAX_ARTIFACT_FILE_BYTES: u64 = MAX_ARTIFACT_BYTES;

/// Why an artifact is not usable.
///
/// Not `Eq`: the compression-bomb refusal carries the ratio it exceeded, and a ratio is a real number. An `Eq` that
/// was implemented by comparing a rounded copy would be a trait that lies about what it compares.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ArtifactError {
    /// A runtime artifact would shadow package metadata or a reserved directory.
    #[error("runtime artifact {path:?} shadows a reserved package path")]
    ReservedPackagePath {
        /// The artifact path supplied by the manifest.
        path: String,
    },
    /// The bundle holds more files than the bound.
    #[error("the artifact holds {found} files, and the limit is {limit}")]
    TooManyFiles {
        /// How many it holds.
        found: usize,
        /// The bound.
        limit: usize,
    },

    /// The bundle is larger than the bound.
    #[error("the artifact is {found} bytes, and the limit is {limit}")]
    TooLarge {
        /// How large it is.
        found: u64,
        /// The bound.
        limit: u64,
    },

    /// Two entries name the same path.
    ///
    /// Refused rather than resolved: an archive with two entries under one name is one whose extraction order
    /// decides the contents, and nothing about it says which the author meant.
    #[error("the artifact lists {path:?} twice")]
    DuplicatePath {
        /// The repeated path.
        path: String,
    },

    /// A path is not a relative, plain path.
    #[error("{path:?} is not a usable path inside an artifact: {reason}")]
    BadPath {
        /// The path that was offered.
        path: String,
        /// Why it is not usable.
        reason: PathRefusal,
    },

    /// Nothing was listed.
    #[error("the artifact holds no files")]
    Empty,

    /// An entry is a kind the host will not write.
    ///
    /// ★ Refused rather than resolved, and the reason is a race rather than a preference: a symbolic link is followed
    /// by whoever opens the path *later*, so a host that resolved one during unpacking would be checking a target that
    /// the archive's own next entry can change.
    #[error("{path:?} is a {kind}, and an artifact may only contain files and directories")]
    ForbiddenEntry {
        /// The entry's path.
        path: String,
        /// What it is.
        kind: &'static str,
    },

    /// A path has more components than the bound.
    ///
    /// A separate refusal from [`Self::BadPath`] because the path is *well formed*: it is simply deeper than the host
    /// agreed to walk, and a message that said "unsafe path" would send an author looking for a `..` that is not
    /// there.
    #[error("{path:?} is {found} components deep, and the limit is {limit}")]
    TooDeep {
        /// The path.
        path: String,
        /// How deep it is.
        found: usize,
        /// The bound.
        limit: usize,
    },

    /// An entry expands further than the ratio allows.
    ///
    /// The archive-bomb bound. A count and a total do not catch it: a single entry that expands to the total from a
    /// few kilobytes compressed passes both, and the ratio is the only one of the three that notices.
    #[error(
        "{path:?} expands {expanded} bytes from {compressed} compressed, more than {limit} times its size"
    )]
    CompressionBomb {
        /// The entry's path.
        path: String,
        /// Its expanded size.
        expanded: u64,
        /// Its compressed size.
        compressed: u64,
        /// The ratio the host allows.
        limit: f64,
    },
}

/// Why a path is not usable inside an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PathRefusal {
    /// It is empty.
    Empty,
    /// It starts at the root of the filesystem.
    Absolute,
    /// It contains a `..` component.
    Traversal,
    /// It contains a component that is a backslash, which is a separator on one platform and a filename character on
    /// the others.
    Backslash,
    /// It contains a null byte.
    NullByte,
    /// It contains a drive letter, as Windows spells one.
    DriveLetter,
    /// It is not valid UTF-8 after the fact, or holds a character a path may not.
    BadCharacter,
    /// It is longer than the bound.
    TooLong,
}

impl core::fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.explain())
    }
}

impl PathRefusal {
    /// A sentence for the author.
    #[must_use]
    pub const fn explain(self) -> &'static str {
        match self {
            Self::Empty => "the path is empty",
            Self::Absolute => "the path starts at the root, and an artifact's paths are relative",
            Self::Traversal => "the path contains `..`, which would leave the artifact",
            Self::Backslash => {
                "the path contains a backslash, which is a separator on one platform and part of a name on others"
            }
            Self::NullByte => "the path contains a null byte",
            Self::DriveLetter => {
                "the path starts with a drive letter, which only means something on Windows"
            }
            Self::BadCharacter => "the path contains a character a path may not",
            Self::TooLong => "the path is too long",
        }
    }
}

/// The longest a path inside an artifact may be.
///
/// Five hundred and twelve bytes, which is the shortest limit any filesystem the application runs on imposes. Longer
/// than that is a path that extracts on one machine and fails on another, and the failure appears as a plugin whose
/// interface is blank on one platform.
pub const MAX_ARTIFACT_PATH_LEN: usize = 512;
