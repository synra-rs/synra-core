//! Read the public pairing columns and the caller's grants from a single SQLite snapshot.

use super::{DbError, SynraDb};
use crate::PluginGrantRow;

/// Device picker data. Addresses, keys and negotiated features stay in the store.
#[derive(Debug, PartialEq, Eq)]
pub struct PluginDeviceRow {
    /// Stable device identifier.
    pub device_id: String,
    /// Name recorded at pairing.
    pub display_name: String,
    /// The host maps this stored label to its public platform enum.
    pub platform: String,
}

impl SynraDb {
    /// Return paired, unblocked peers for an enabled and approved plugin.
    /// The host supplies the capability matcher, keeping capability grammar out of storage.
    /// A refusal returns `None`. A successful read with no peers returns `Some(Vec::new())`.
    ///
    /// # Errors
    /// Returns a database error when the authorization or device query cannot complete.
    pub fn plugin_devices(
        &self,
        plugin_id: &str,
        permits: impl FnOnce(&[PluginGrantRow]) -> bool,
    ) -> Result<Option<Vec<PluginDeviceRow>>, DbError> {
        let sql_error = |error: rusqlite::Error| DbError::Statement {
            why: error.to_string(),
        };
        let transaction = self.connection.unchecked_transaction().map_err(sql_error)?;
        if !self.plugin_is_allowed(plugin_id)? || !permits(&self.plugin_grants(plugin_id)?) {
            return Ok(None);
        }
        let rows = transaction
            .prepare_cached(
                "SELECT device_id, display_name, platform FROM paired_devices
                 WHERE blocked = 0 ORDER BY display_name, device_id",
            )
            .map_err(sql_error)?
            .query_map([], |row| {
                Ok(PluginDeviceRow {
                    device_id: row.get(0)?,
                    display_name: row.get(1)?,
                    platform: row.get(2)?,
                })
            })
            .map_err(sql_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        transaction.commit().map_err(sql_error)?;
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod tests;
