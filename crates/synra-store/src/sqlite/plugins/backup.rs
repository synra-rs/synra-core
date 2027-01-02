//! Project only reinstall metadata, without loading each manifest or denied grant.
use super::{DbError, SynraDb};
use crate::PluginEntry;

impl SynraDb {
    pub(crate) fn backup_plugins(&self) -> Result<Vec<PluginEntry>, DbError> {
        self.read_backup_plugins()
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })
    }

    fn read_backup_plugins(&self) -> rusqlite::Result<Vec<PluginEntry>> {
        let mut statement = self.connection.prepare(
            "SELECT p.plugin_id, p.enabled, v.version, g.capability
             FROM plugins p
             LEFT JOIN plugin_versions v ON v.plugin_id = p.plugin_id AND v.active = 1
             LEFT JOIN plugin_grants g ON g.plugin_id = p.plugin_id AND g.granted = 1
             ORDER BY p.plugin_id, g.capability",
        )?;
        let mut rows = statement.query([])?;
        let mut entries = Vec::<PluginEntry>::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if entries.last().is_none_or(|entry| entry.plugin_id != id) {
                entries.push(PluginEntry {
                    plugin_id: id,
                    enabled: row.get(1)?,
                    version: row.get(2)?,
                    source: None,
                    grants: Vec::new(),
                });
            }
            if let Some(grant) = row.get::<_, Option<String>>(3)?
                && let Some(entry) = entries.last_mut()
            {
                entry.grants.push(grant);
            }
        }
        Ok(entries)
    }
}

#[test]
fn backup_keeps_plugins_without_versions_and_groups_only_approved_grants() {
    let mut db = SynraDb::open_in_memory().unwrap();
    db.migrate().unwrap();
    for id in ["b", "a"] {
        db.insert_plugin(id, true, true, "healthy", 1, 1).unwrap();
    }
    db.record_plugin_version(&crate::PluginVersionRecord {
        plugin_id: "b",
        version: "2",
        manifest: "{}",
        ..Default::default()
    })
    .unwrap();
    db.record_grants(
        "b",
        &[("z".into(), true), ("a".into(), true), ("b".into(), false)],
        1,
        "digest",
    )
    .unwrap();
    let entries = db.backup_plugins().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].plugin_id, "a");
    assert!(entries[0].version.is_none() && entries[0].grants.is_empty());
    assert_eq!(entries[1].version.as_deref(), Some("2"));
    assert_eq!(entries[1].grants, ["a", "z"]);
}
