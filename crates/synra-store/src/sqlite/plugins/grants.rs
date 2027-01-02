use super::{DbError, PluginGrantRow, RowError, SynraDb, params};

pub(super) fn decode(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PluginGrantRow, RowError>> {
    Ok(PluginGrantRow::from_columns(
        row.get::<_, Option<String>>(0)?.as_deref(),
        row.get::<_, Option<i64>>(1)?,
        row.get::<_, Option<i64>>(2)?,
        row.get::<_, Option<String>>(3)?.as_deref(),
    ))
}

impl SynraDb {
    /// What the user granted and refused, with the manifest the decision was made against.
    ///
    /// The digest is carried back for one reason: an upgrade whose manifest has a different digest is a request for
    /// consent again, and a caller cannot detect that from the capability list alone — a plugin that added a capability
    /// it declares but that the user had already refused looks unchanged from the list.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the lookup is refused.
    pub fn plugin_grants(&self, plugin_id: &str) -> Result<Vec<PluginGrantRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM plugin_grants WHERE plugin_id = ?1 ORDER BY capability",
            crate::records::columns::PLUGIN_GRANT.join(", ")
        );
        let mut statement =
            self.connection
                .prepare_cached(&sql)
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })?;
        let rows = statement
            .query_map(params![plugin_id], decode)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            .collect::<Result<Vec<Result<PluginGrantRow, RowError>>, _>>()
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;

        rows.into_iter()
            .collect::<Result<Vec<PluginGrantRow>, RowError>>()
            .map_err(DbError::from)
    }

    /// Records what the user decided about each capability a plugin declares.
    ///
    /// # ★ Why this is the missing writer, and why it lives here
    ///
    /// `plugin_grants` had a reader (`plugin_grants`, above) and a row type and a schema and an index — and **no writer
    /// at all**. Every `INSERT INTO plugin_grants` in the workspace was in a test. So the settings screen showed two
    /// empty lists, and the loader took the manifest's own declaration as the grant instead, because there was nothing
    /// else to take.
    ///
    /// `decided_ms` and `manifest_digest` are per decision rather than per plugin because both answer "which document
    /// did the user agree to": a plugin that ships an update adding a capability has a different digest, so the rows
    /// that predate it are visibly older than the manifest now on disk. That is what makes silent capability growth
    /// detectable rather than invisible.
    ///
    /// Each row is upserted, so a user who changes their mind overwrites the decision rather than accumulating history —
    /// the audit trail is where "what happened" lives, and this table is the current state.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when a write is refused. A capability string that is not valid is *stored as given*
    /// rather than validated here: this crate does not own the capability grammar, and a refusal from the wrong layer
    /// is one the caller cannot act on.
    pub fn record_grants(
        &self,
        plugin_id: &str,
        decisions: &[(String, bool)],
        decided_ms: i64,
        manifest_digest: &str,
    ) -> Result<usize, DbError> {
        timed_write!(self, "plugin", {
            let transaction = self
                .connection
                .unchecked_transaction()
                .map_err(|error| statement_error(&error))?;
            write_grants(
                &transaction,
                plugin_id,
                decisions,
                decided_ms,
                manifest_digest,
            )?;
            transaction
                .commit()
                .map_err(|error| statement_error(&error))?;
            Ok(decisions.len())
        })
    }

    /// Replace all decisions for one manifest and its trust flag in a single commit.
    /// Returns false if the plugin no longer exists. Its enabled preference is unchanged.
    ///
    /// # Errors
    /// A failed write rolls back trust, grants and the authority revision together.
    pub fn record_plugin_consent(
        &self,
        plugin_id: &str,
        decisions: &[(String, bool)],
        trusted: bool,
        decided_ms: i64,
        manifest_digest: &str,
    ) -> Result<bool, DbError> {
        timed_write!(self, "plugin", {
            let transaction = self
                .connection
                .unchecked_transaction()
                .map_err(|error| statement_error(&error))?;
            let found = transaction
                .execute(
                    "UPDATE plugins SET trusted = ?2, updated_at_ms = ?3 WHERE plugin_id = ?1",
                    params![plugin_id, i64::from(trusted), decided_ms],
                )
                .map_err(|error| statement_error(&error))?;
            if found == 0 {
                return Ok(false);
            }
            transaction
                .execute(
                    "DELETE FROM plugin_grants WHERE plugin_id = ?1",
                    [plugin_id],
                )
                .map_err(|error| statement_error(&error))?;
            write_grants(
                &transaction,
                plugin_id,
                decisions,
                decided_ms,
                manifest_digest,
            )?;
            transaction
                .commit()
                .map_err(|error| statement_error(&error))?;
            Ok(true)
        })
    }

    /// Commit a verified backup version, its exact consent and switch together.
    ///
    /// # Errors
    /// A rejected write rolls back all changes including the active version.
    pub fn restore_plugin(
        &self,
        record: &crate::PluginVersionRecord<'_>,
        decisions: &[(String, bool)],
        digest: &str,
        enabled: bool,
    ) -> Result<(), DbError> {
        timed_write!(self, "plugin", {
            let tx = self
                .connection
                .unchecked_transaction()
                .map_err(|e| statement_error(&e))?;
            let id = record.plugin_id;
            let trusted = decisions.iter().any(|(_, allowed)| *allowed);
            let now = record.installed_ms;
            if self.plugin_is_installed(id)? {
                tx.execute("UPDATE plugins SET trusted = ?2, enabled = ?3, updated_at_ms = ?4 WHERE plugin_id = ?1",
                    params![id, trusted, enabled && trusted, now]).map_err(|e| statement_error(&e))?;
            } else {
                self.insert_plugin(id, enabled && trusted, trusted, "installed", now, now)?;
            }
            record.activate(&tx).map_err(|e| statement_error(&e))?;
            tx.execute("DELETE FROM plugin_grants WHERE plugin_id = ?1", [id])
                .map_err(|e| statement_error(&e))?;
            write_grants(&tx, id, decisions, now, digest)?;
            tx.commit().map_err(|e| statement_error(&e))
        })
    }

    /// Removes a plugin's record: its row and every consent decision recorded against it.
    ///
    /// # Why `&mut self`
    ///
    /// Because the two deletes have to land **together**. A window in which the row is gone and the grants remain is a
    /// plugin the interface no longer lists but whose permissions still authorise calls; the opposite window leaves a
    /// plugin with no permissions that the list still offers. Neither is a state a user could see and repair, and a
    /// transaction is what rules both out.
    ///
    /// # Returns
    ///
    /// Whether a row was removed, so a caller can tell "removed" from "there was nothing there" — a second removal is
    /// answered honestly rather than reported as a success.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when either delete is refused. The transaction is dropped unfinished, so nothing changed.
    pub fn remove_plugin(&mut self, plugin_id: &str) -> Result<bool, DbError> {
        timed_write!(self, "plugin", {
            let transaction =
                self.connection
                    .transaction()
                    .map_err(|error| DbError::Statement {
                        why: error.to_string(),
                    })?;
            let removed = transaction
                .execute(
                    "DELETE FROM plugins WHERE plugin_id = ?1",
                    params![plugin_id],
                )
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })?;
            // ★ The decisions go with it. A grant recorded against a plugin that no longer exists is not history worth
            // keeping — `plugin_grants` is the current state, not a log — and leaving the rows would mean a reinstall
            // inherited the old consent, which is the one thing consent must never do.
            transaction
                .execute(
                    "DELETE FROM plugin_grants WHERE plugin_id = ?1",
                    params![plugin_id],
                )
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })?;
            transaction.commit().map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;
            Ok(removed > 0)
        })
    }
}

fn statement_error(error: &rusqlite::Error) -> DbError {
    DbError::Statement {
        why: error.to_string(),
    }
}

fn write_grants(
    transaction: &rusqlite::Transaction<'_>,
    plugin_id: &str,
    decisions: &[(String, bool)],
    decided_ms: i64,
    manifest_digest: &str,
) -> Result<(), DbError> {
    let mut statement = transaction.prepare(
            "INSERT INTO plugin_grants (plugin_id, capability, granted, decided_ms, manifest_digest) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(plugin_id, capability) DO UPDATE SET \
                granted = excluded.granted, \
                decided_ms = excluded.decided_ms, \
                manifest_digest = excluded.manifest_digest",
        )
        .map_err(|error| statement_error(&error))?;

    for (capability, granted) in decisions {
        statement
            .execute(params![
                plugin_id,
                capability,
                i64::from(*granted),
                decided_ms,
                manifest_digest
            ])
            .map_err(|error| statement_error(&error))?;
    }
    Ok(())
}
