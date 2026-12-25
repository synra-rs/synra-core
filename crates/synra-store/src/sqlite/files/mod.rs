//! Index for plugin-owned bytes. The runtime checks the capability for each operation.
//! This module checks installation identity and authority revision again inside SQLite.

use super::{PluginVersionRecord, SynraDb};
use rusqlite::{Connection, OptionalExtension as _, params};
use synra_protocol::RequestId;

mod journal;
mod query;
pub use journal::PendingFile;
pub use query::{FilePage, FileRecord};
#[cfg(test)]
mod tests;

/// Maximum combined size of saved files and reservations per plugin.
pub const MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Upper bound on rows, including zero-byte files.
pub const MAX_FILES: u32 = 4096;
/// Maximum rows returned by one request.
pub const PAGE_SIZE: u16 = 32;

/// A storage or authorization failure. Detailed database diagnostics stay on the host.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// No current grant, binding or matching row.
    #[error("file unavailable")]
    Unavailable,
    /// The reservation would exceed a storage limit.
    #[error("file quota exceeded")]
    Quota,
    /// Failure to access the local index.
    #[error("file index unavailable")]
    Database(#[from] rusqlite::Error),
    /// An invalid identifier was read from the database.
    #[error("invalid file record")]
    Corrupt,
}

/// A fresh lookup of an enabled installation. Never accepted from guest input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileScope {
    space: RequestId,
    revision: i64,
}

impl FileScope {
    /// Host-only directory component. It must never be exposed in plugin results.
    #[must_use]
    pub const fn space(self) -> RequestId {
        self.space
    }

    fn check(self, db: &Connection) -> Result<(), FileError> {
        let allowed = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM authorized_file_spaces
                           WHERE space = ?1 AND authority_revision = ?2)",
            params![self.space.to_string(), self.revision],
            |row| row.get::<_, bool>(0),
        )?;
        if allowed {
            Ok(())
        } else {
            Err(FileError::Unavailable)
        }
    }
}

// Called in the same transaction as activation. SQL NULL never matches another NULL
// in the unique index, so even a byte-identical unsigned reinstall gets a new space.
pub(super) fn bind(db: &Connection, record: &PluginVersionRecord<'_>) -> rusqlite::Result<()> {
    let space: String = db.query_row(
        "INSERT INTO file_spaces(space, plugin_id, publisher_id, fingerprint)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(plugin_id, publisher_id, fingerprint) DO UPDATE SET plugin_id = excluded.plugin_id
         RETURNING space",
        params![
            RequestId::new().to_string(),
            record.plugin_id,
            record.signer.map(|s| s.publisher_id),
            record.signer.map(|s| s.fingerprint)
        ],
        |row| row.get(0),
    )?;
    db.execute(
        "INSERT INTO file_bindings(plugin_id, space) VALUES (?1, ?2)
         ON CONFLICT(plugin_id) DO UPDATE SET space = excluded.space",
        params![record.plugin_id, space],
    )?;
    Ok(())
}

impl SynraDb {
    fn scoped_files<T>(
        &self,
        scope: FileScope,
        action: impl FnOnce(&Connection, &str) -> Result<T, FileError>,
    ) -> Result<T, FileError> {
        let tx = self.connection.unchecked_transaction()?;
        scope.check(&tx)?;
        let result = action(&tx, &scope.space.to_string())?;
        tx.commit()?;
        Ok(result)
    }

    /// Resolve a runtime identity to its private file space.
    ///
    /// # Errors
    /// Returns an error for a missing, disabled, revoked or stale installation or an unreadable index.
    pub fn file_scope(&self, plugin: &str, revision: i64) -> Result<FileScope, FileError> {
        let value: String = self
            .connection
            .query_row(
                "SELECT space FROM authorized_file_spaces
             WHERE plugin_id = ?1 AND authority_revision = ?2",
                params![plugin, revision],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(FileError::Unavailable)?;
        Ok(FileScope {
            space: value.parse().map_err(|_| FileError::Corrupt)?,
            revision,
        })
    }
}
