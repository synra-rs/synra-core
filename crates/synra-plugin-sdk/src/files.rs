//! Private file metadata and platform actions. No call accepts a filesystem path.
use crate::{Outcome, host};

/// Stable within a verified installation. The host rechecks ownership on each call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileId(String);

impl FileId {
    /// Restore an ID from a list entry, completed task or plugin storage.
    #[must_use]
    pub const fn from_saved(id: String) -> Self {
        Self(id)
    }

    /// The opaque value suitable for plugin storage.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Look up one published file belonging to this installation.
    #[must_use]
    pub fn info(&self) -> Outcome {
        host::file_info(&self.0)
    }

    /// Request a user-chosen destination for a private copy.
    #[must_use]
    pub fn export(&self) -> Outcome {
        host::file_export(&self.0)
    }

    /// Ask the foreground platform to locate the private copy.
    #[must_use]
    pub fn reveal(&self) -> Outcome {
        host::file_reveal(&self.0)
    }

    /// Ask the foreground platform to open the private copy with a system app.
    #[must_use]
    pub fn open(&self) -> Outcome {
        host::file_open(&self.0)
    }

    /// Remove one private copy without touching user exports.
    #[must_use]
    pub fn remove(&self) -> Outcome {
        host::file_remove(&self.0)
    }
}

/// Fetch a page of metadata. Use the previous response's next cursor to continue.
#[must_use]
pub fn list(before: Option<&str>) -> Outcome {
    host::file_list(before.unwrap_or_default())
}

/// Consume a selection handle for local import. This operation sends no bytes to a peer.
#[must_use]
pub fn import(handle: &str) -> Outcome {
    host::file_import(handle)
}
