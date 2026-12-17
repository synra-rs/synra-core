use rusqlite::{OptionalExtension as _, params};

use crate::records::{RowError, SyncRow, columns};

use super::{DbError, SynraDb};

/// Facts for a single peer query, from one SQLite snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationStatus {
    /// The active package version.
    pub version: String,
    /// Digest of the installed artifact, when known.
    pub digest: Option<String>,
    /// Whether the user approved this installation.
    pub trusted: bool,
    /// Whether the user enabled it.
    pub enabled: bool,
    /// True when the one requested grant is present or none was requested.
    pub allowed: bool,
}

impl SynraDb {
    /// Read one active installation without loading manifests, inventory or unrelated grants.
    ///
    /// # Errors
    /// Returns a statement error when SQLite cannot answer.
    pub fn installation_status(
        &self,
        plugin_id: &str,
        capability: Option<&str>,
    ) -> Result<Option<InstallationStatus>, DbError> {
        let failure = |error: rusqlite::Error| DbError::Statement {
            why: error.to_string(),
        };
        self.connection
            .prepare_cached(
                "SELECT v.version, NULLIF(v.digest, ''), p.trusted, p.enabled, \
                (?2 IS NULL OR EXISTS (SELECT 1 FROM plugin_grants g \
                   WHERE g.plugin_id = p.plugin_id AND g.capability = ?2 AND g.granted = 1)) \
             FROM plugins p JOIN plugin_versions v ON v.plugin_id = p.plugin_id AND v.active = 1 \
             WHERE p.plugin_id = ?1",
            )
            .map_err(failure)?
            .query_row(params![plugin_id, capability], |row| {
                Ok(InstallationStatus {
                    version: row.get(0)?,
                    digest: row.get(1)?,
                    trusted: row.get(2)?,
                    enabled: row.get(3)?,
                    allowed: row.get(4)?,
                })
            })
            .optional()
            .map_err(failure)
    }

    /// What every device holds, ordered so two reads agree.
    ///
    /// # Errors
    ///
    /// As [`SynraDb::plugins`].
    pub fn sync_records(&self) -> Result<Vec<SyncRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM sync_records ORDER BY plugin_id, peer_device",
            columns::SYNC.join(", ")
        );
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;
        let rows = statement
            .query_map([], |row| {
                Ok(SyncRow::from_columns(
                    row.get::<_, Option<String>>(0)?.as_deref(),
                    row.get::<_, Option<String>>(1)?.as_deref(),
                    row.get::<_, Option<String>>(2)?.as_deref(),
                    row.get::<_, Option<String>>(3)?.as_deref(),
                    row.get::<_, Option<i64>>(4)?,
                ))
            })
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            // The same shape as `plugins.rs`, and for the same reason: the closure cannot answer a `RowError`, so it
            // answers `Result<Result<SyncRow, RowError>, rusqlite::Error>` — outer first, then inner.
            .collect::<Result<Vec<Result<SyncRow, RowError>>, _>>()
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;
        rows.into_iter()
            .collect::<Result<Vec<SyncRow>, RowError>>()
            .map_err(DbError::from)
    }

    /// Records what a peer holds for a plugin, replacing what was known.
    ///
    /// ★ **It replaces rather than appends**, because the table's primary key is `(plugin_id, peer_device)` and that is
    /// the right shape: this answers "does the peer already have it", and two rows for one peer would make that question
    /// have two answers. The history of rounds is [`crate::plugin_sync::SyncRecord`]'s job.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the write fails.
    pub fn record_sync(
        &self,
        plugin_id: &str,
        peer_device: &str,
        version: &str,
        digest: &str,
        synced_at_ms: i64,
    ) -> Result<(), DbError> {
        timed_write!(self, "sync", {
            self.connection
                .execute(
                    "INSERT INTO sync_records (plugin_id, peer_device, version, digest, synced_at_ms) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(plugin_id, peer_device) DO UPDATE SET \
                         version = excluded.version, \
                         digest = excluded.digest, \
                         synced_at_ms = excluded.synced_at_ms",
                    params![plugin_id, peer_device, version, digest, synced_at_ms],
                )
                .map_err(|error| DbError::Statement { why: error.to_string() })?;
            Ok(())
        })
    }

    /// An explicit absence concerns only the package and peer we asked about.
    ///
    /// # Errors
    /// Returns a statement error when the row cannot be removed.
    pub fn forget_synced_plugin(&self, plugin_id: &str, peer_device: &str) -> Result<(), DbError> {
        timed_write!(self, "sync", {
            self.connection
                .execute(
                    "DELETE FROM sync_records WHERE plugin_id = ?1 AND peer_device = ?2",
                    params![plugin_id, peer_device],
                )
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })?;
            Ok(())
        })
    }
}
