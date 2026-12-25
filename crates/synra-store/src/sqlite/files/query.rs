//! Keyset pagination with a fixed upper bound, independent of the number of files on disk.
use super::{FileError, FileScope, PAGE_SIZE, SynraDb};
use rusqlite::{OptionalExtension as _, params};
use synra_protocol::{DeviceId, RequestId};

/// Metadata of a saved resource, independent from the transient owning task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// Local file identifier, allocated independently from the transfer.
    pub id: RequestId,
    /// Host task that submitted this file.
    pub task: RequestId,
    /// Display label, never used to identify the storage location.
    pub name: String,
    /// Exact size in bytes.
    pub bytes: u64,
    /// Source device, absent for local imports.
    pub source: Option<DeviceId>,
    /// Local wall clock at receipt in milliseconds.
    pub created_ms: i64,
}

/// A bounded newest-first page.
#[derive(Debug)]
pub struct FilePage {
    /// Visible entries only.
    pub items: Vec<FileRecord>,
    /// Pass this ID as the exclusive upper bound of the next query.
    pub next: Option<RequestId>,
}

fn decode(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileRecord> {
    let bad_id = || rusqlite::Error::InvalidQuery;
    Ok(FileRecord {
        id: row.get::<_, String>(0)?.parse().map_err(|_| bad_id())?,
        task: row.get::<_, String>(1)?.parse().map_err(|_| bad_id())?,
        name: row.get(2)?,
        bytes: u64::try_from(row.get::<_, i64>(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
        source: row
            .get::<_, Option<String>>(4)?
            .map(|s| s.parse())
            .transpose()
            .map_err(|_| bad_id())?,
        created_ms: row.get(5)?,
    })
}

impl SynraDb {
    /// Return a page of committed files from this installation only.
    ///
    /// # Errors
    /// Returns an error on stale authority, database failure or malformed rows.
    pub fn file_page(
        &self,
        scope: FileScope,
        before: Option<RequestId>,
    ) -> Result<FilePage, FileError> {
        self.scoped_files(scope, |db, space| {
            let mut statement = db.prepare(
                "SELECT file_id, task_id, name, bytes, source, created_ms FROM plugin_files
                 WHERE space = ?1 AND state = 'ready' AND file_id < ?2
                 ORDER BY file_id DESC LIMIT ?3",
            )?;
            // 'g' sorts after all canonical lower-case hexadecimal UUIDs.
            let upper = before.map_or_else(|| "g".to_owned(), |id| id.to_string());
            let mut items = statement
                .query_map(params![space, upper, PAGE_SIZE + 1], decode)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let next = if items.len() > usize::from(PAGE_SIZE) {
                items.pop();
                items.last().map(|file| file.id)
            } else {
                None
            };
            Ok(FilePage { items, next })
        })
    }

    /// Resolve a file ID inside a single scope. Inaccessible and absent IDs are indistinguishable.
    ///
    /// # Errors
    /// Returns an error on stale authority, an unreadable index or a missing file.
    pub fn file_info(&self, scope: FileScope, id: RequestId) -> Result<FileRecord, FileError> {
        self.scoped_files(scope, |db, space| {
            db.query_row(
                "SELECT file_id, task_id, name, bytes, source, created_ms FROM plugin_files
                 WHERE space = ?1 AND file_id = ?2 AND state = 'ready'",
                params![space, id.to_string()],
                decode,
            )
            .optional()?
            .ok_or(FileError::Unavailable)
        })
    }
}
