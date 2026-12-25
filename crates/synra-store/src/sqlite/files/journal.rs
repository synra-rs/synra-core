//! A reservation precedes any file creation. After a crash, only unfinished
//! reservations and explicit deletions can be reclaimed by the host.
use super::{FileError, FileRecord, FileScope, MAX_BYTES, MAX_FILES, PAGE_SIZE, SynraDb};
use rusqlite::params;
use synra_protocol::RequestId;

/// Host-only cleanup ticket. Both components are generated locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingFile {
    space: RequestId,
    id: RequestId,
    // Only a live reservation can publish. Recovery and deletion are cleanup-only.
    revision: Option<i64>,
}

impl PendingFile {
    /// Private directory identifier.
    #[must_use]
    pub const fn space(self) -> RequestId {
        self.space
    }

    /// File identifier.
    #[must_use]
    pub const fn id(self) -> RequestId {
        self.id
    }
}

impl SynraDb {
    /// Reserve a file count and byte budget before creating the temporary copy.
    ///
    /// # Errors
    /// Rejects stale owners, duplicate tasks, quota violations and database errors.
    pub fn reserve_file(
        &self,
        scope: FileScope,
        file: &FileRecord,
    ) -> Result<PendingFile, FileError> {
        if file.bytes > MAX_BYTES {
            return Err(FileError::Quota);
        }
        let bytes = i64::try_from(file.bytes).map_err(|_| FileError::Quota)?;
        let remaining = i64::try_from(MAX_BYTES - file.bytes).map_err(|_| FileError::Quota)?;
        self.scoped_files(scope, |db, space| {
            let inserted = db.execute(
                "INSERT INTO plugin_files(space, file_id, task_id, name, bytes, source, created_ms, state)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, 'staging'
                 FROM (SELECT COUNT(*) AS used, COALESCE(SUM(bytes), 0) AS total
                       FROM plugin_files WHERE space = ?1)
                 WHERE used < ?8 AND total <= ?9",
                params![space, file.id.to_string(), file.task.to_string(), file.name, bytes,
                    file.source.map(|id| id.to_string()), file.created_ms, MAX_FILES, remaining],
            )?;
            if inserted == 0 {
                return Err(FileError::Quota);
            }
            Ok(PendingFile { space: scope.space, id: file.id, revision: Some(scope.revision) })
        })
    }

    /// Publish the verified bytes after they have been durably placed in their final directory.
    ///
    /// # Errors
    /// Fails if authorization changed, the reservation is absent or the transaction fails.
    pub fn publish_file(&self, scope: FileScope, file: PendingFile) -> Result<(), FileError> {
        if scope.space != file.space || file.revision != Some(scope.revision) {
            return Err(FileError::Unavailable);
        }
        self.file_transition(scope, file.id, "staging", "ready")
    }

    /// Hide the file before physical deletion. Failed physical deletion remains recoverable.
    ///
    /// # Errors
    /// Rejects absent files, stale owners and database errors.
    pub fn begin_file_removal(
        &self,
        scope: FileScope,
        id: RequestId,
    ) -> Result<PendingFile, FileError> {
        self.file_transition(scope, id, "ready", "deleting")?;
        Ok(PendingFile {
            space: scope.space,
            id,
            revision: None,
        })
    }

    fn file_transition(
        &self,
        scope: FileScope,
        id: RequestId,
        from: &str,
        to: &str,
    ) -> Result<(), FileError> {
        self.scoped_files(scope, |db, space| {
            let changed = db.execute(
                "UPDATE plugin_files SET state = ?4 WHERE space = ?1 AND file_id = ?2 AND state = ?3",
                params![space, id.to_string(), from, to],
            )?;
            if changed != 1 {
                return Err(FileError::Unavailable);
            }
            Ok(())
        })
    }

    /// Enumerate abandoned work on exclusive startup, before accepting live transfers.
    ///
    /// # Errors
    /// Returns an error on database failure or malformed identifiers.
    pub fn pending_files(&self, after: Option<PendingFile>) -> Result<Vec<PendingFile>, FileError> {
        let mut statement = self.connection.prepare(
            "SELECT space, file_id FROM plugin_files WHERE state != 'ready'
             AND (space, file_id) > (?1, ?2) ORDER BY space, file_id LIMIT ?3",
        )?;
        let start = after
            .map(|p| (p.space.to_string(), p.id.to_string()))
            .unwrap_or_default();
        let rows = statement.query_map(params![start.0, start.1, PAGE_SIZE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        rows.map(|pair| {
            let (space, id) = pair?;
            Ok(PendingFile {
                revision: None,
                space: space.parse().map_err(|_| FileError::Corrupt)?,
                id: id.parse().map_err(|_| FileError::Corrupt)?,
            })
        })
        .collect()
    }

    /// Forget an unfinished file after both staging and final paths are absent.
    /// A delayed cleanup must never remove the index entry of a published file.
    ///
    /// # Errors
    /// Returns an error if the database refuses the operation.
    pub fn finish_file_cleanup(&self, file: PendingFile) -> Result<bool, FileError> {
        Ok(self.connection.execute(
            "DELETE FROM plugin_files WHERE space = ?1 AND file_id = ?2 AND state != 'ready'",
            params![file.space.to_string(), file.id.to_string()],
        )? == 1)
    }
}
