//! Read installed cards in one transaction, without repeating each manifest per grant.
use std::collections::HashMap;

use super::{DbError, PluginGrantRow, PluginRow, SynraDb, grants, state};
use crate::ActiveVersion;

/// Display data only. Activation and consent always re-read current authority.
pub struct PluginCatalogEntry {
    /// Durable installation state.
    pub plugin: PluginRow,
    /// Authority generation to bind user actions to.
    pub revision: i64,
    /// Incomplete installations stay visible even without an active version.
    pub version: Option<ActiveVersion>,
    /// The active version's exact manifest text.
    pub manifest: Option<String>,
    /// Decisions ordered by capability.
    pub grants: Vec<PluginGrantRow>,
}

fn failure(error: &rusqlite::Error) -> DbError {
    DbError::Statement {
        why: error.to_string(),
    }
}

impl SynraDb {
    /// Read all cards ordered by plugin ID with two queries independent of catalog size.
    ///
    /// # Errors
    /// Refuses incomplete reads and malformed storage rows.
    pub fn plugin_catalog(&self) -> Result<Vec<PluginCatalogEntry>, DbError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|error| failure(&error))?;
        let entries = cards(&tx, decisions(&tx)?)?;
        tx.commit().map_err(|error| failure(&error))?;
        Ok(entries)
    }
}

fn decisions(
    tx: &rusqlite::Transaction<'_>,
) -> Result<HashMap<String, Vec<PluginGrantRow>>, DbError> {
    let sql = format!(
        "SELECT {}, plugin_id FROM plugin_grants ORDER BY plugin_id, capability",
        crate::records::columns::PLUGIN_GRANT.join(", ")
    );
    let mut statement = tx.prepare(&sql).map_err(|error| failure(&error))?;
    let mut rows = statement.query([]).map_err(|error| failure(&error))?;
    let mut grouped = HashMap::<String, Vec<PluginGrantRow>>::new();
    while let Some(row) = rows.next().map_err(|error| failure(&error))? {
        let id = row.get(4).map_err(|error| failure(&error))?;
        grouped
            .entry(id)
            .or_default()
            .push(grants::decode(row).map_err(|error| failure(&error))??);
    }
    Ok(grouped)
}

fn cards(
    tx: &rusqlite::Transaction<'_>,
    mut grants: HashMap<String, Vec<PluginGrantRow>>,
) -> Result<Vec<PluginCatalogEntry>, DbError> {
    let sql = format!(
        "SELECT p.{}, p.authority_revision, v.version, v.artifact, v.digest,
                v.publisher_id, v.fingerprint, v.manifest
         FROM plugins p LEFT JOIN plugin_versions v ON v.plugin_id = p.plugin_id AND v.active = 1
         ORDER BY p.plugin_id",
        crate::records::columns::PLUGIN.join(", p.")
    );
    let mut statement = tx.prepare(&sql).map_err(|error| failure(&error))?;
    let mut rows = statement.query([]).map_err(|error| failure(&error))?;
    let mut result = Vec::new();
    while let Some(row) = rows.next().map_err(|error| failure(&error))? {
        let plugin = state::decode(row).map_err(|error| failure(&error))??;
        let version = match row.get(7).map_err(|error| failure(&error))? {
            None => None,
            Some(version) => Some(ActiveVersion {
                version,
                artifact: row.get(8).map_err(|error| failure(&error))?,
                digest: row.get(9).map_err(|error| failure(&error))?,
                publisher_id: row.get(10).map_err(|error| failure(&error))?,
                fingerprint: row.get(11).map_err(|error| failure(&error))?,
            }),
        };
        result.push(PluginCatalogEntry {
            grants: grants.remove(&plugin.plugin_id).unwrap_or_default(),
            revision: row.get(6).map_err(|error| failure(&error))?,
            plugin,
            version,
            manifest: row.get(12).map_err(|error| failure(&error))?,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
