//! A version switch and its inherited consent are one database transaction.

use rusqlite::params;

use super::{DbError, PluginUpdateCheck, SynraDb};

/// The verified version being committed and the previous consent it may inherit.
#[derive(Debug)]
pub struct PluginReplacement<'a> {
    /// Exact verified version, including the signer, if present.
    pub record: super::PluginVersionRecord<'a>,
    /// Digest of those bytes.
    pub manifest_digest: &'a str,
    /// Previous manifest digest, only when the verified publisher and permissions permit inheriting its decisions.
    pub previous_manifest_digest: Option<&'a str>,
    /// Capabilities retained by the new manifest; removed capabilities lose their grants.
    pub capabilities: &'a [String],
    /// The check that authorized an automatic replacement.
    pub expected_update: Option<&'a PluginUpdateCheck>,
}

impl SynraDb {
    /// Atomically changes the active version and either carries matching consent forward or clears approval.
    ///
    /// No permission is added or granted here. Existing granted and denied choices and their decision times survive only
    /// when every decision belongs to the supplied previous manifest. Any failure leaves all previous rows unchanged.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] for a missing installed row or a refused write; [`DbError::NotJson`] for serialization.
    pub fn replace_plugin_version(
        &self,
        replacement: &PluginReplacement<'_>,
    ) -> Result<(), DbError> {
        timed_write!(self, "plugin", {
            let capabilities =
                serde_json::to_string(replacement.capabilities).map_err(|error| {
                    DbError::NotJson {
                        why: error.to_string(),
                    }
                })?;
            let operation = || -> rusqlite::Result<bool> {
                let transaction = self.connection.unchecked_transaction()?;
                let record = &replacement.record;
                if let Some(check) = replacement.expected_update
                    && (check.plugin_id != record.plugin_id
                        || check.available_version.as_deref() != Some(record.version)
                        || !check.is_current(&transaction)?)
                {
                    return Ok(false);
                }
                let preserve: bool = transaction.query_row(
                    "SELECT ?2 IS NOT NULL AND (?3 = '[]' OR EXISTS (SELECT 1 FROM plugin_grants WHERE plugin_id = ?1))
                     AND NOT EXISTS (SELECT 1 FROM plugin_grants WHERE plugin_id = ?1 AND manifest_digest != ?2)",
                    params![record.plugin_id, replacement.previous_manifest_digest, capabilities], |row| row.get(0),
                )?;
                let changed = transaction.execute(
                    "UPDATE plugins SET enabled = CASE WHEN ?2 THEN enabled ELSE 0 END,
                     trusted = CASE WHEN ?3 THEN trusted ELSE 0 END, updated_at_ms = ?4 WHERE plugin_id = ?1",
                    params![record.plugin_id, replacement.previous_manifest_digest.is_some(), preserve, record.installed_ms],
                )?;
                if changed == 0 {
                    return Err(rusqlite::Error::QueryReturnedNoRows);
                }
                if preserve {
                    transaction.execute("DELETE FROM plugin_grants WHERE plugin_id = ?1 AND capability NOT IN (SELECT value FROM json_each(?2))", params![record.plugin_id, capabilities])?;
                    transaction.execute(
                        "UPDATE plugin_grants SET manifest_digest = ?2 WHERE plugin_id = ?1",
                        params![record.plugin_id, replacement.manifest_digest],
                    )?;
                } else {
                    transaction.execute(
                        "DELETE FROM plugin_grants WHERE plugin_id = ?1",
                        params![record.plugin_id],
                    )?;
                }
                record.activate(&transaction)?;
                transaction.commit()?;
                Ok(true)
            };
            if operation().map_err(|error| DbError::Statement {
                why: error.to_string(),
            })? {
                Ok(())
            } else {
                Err(DbError::Statement {
                    why: "the automatic update check is no longer current".to_owned(),
                })
            }
        })
    }
}

#[cfg(test)]
mod tests;
