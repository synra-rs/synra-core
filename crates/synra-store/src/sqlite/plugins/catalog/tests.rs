use super::*;
use crate::sqlite::PluginVersionRecord;

#[test]
fn catalog_matches_individual_lookups_even_for_incomplete_installations() {
    let mut db = SynraDb::open_in_memory().unwrap();
    assert!(db.plugin_catalog().is_err());
    db.migrate().unwrap();
    assert!(db.plugin_catalog().unwrap().is_empty());
    for id in ["@a/z", "@a/a"] {
        db.register_plugin(&PluginVersionRecord {
            plugin_id: id,
            version: "1.2.3",
            artifact: "bin/p.wasm",
            digest: "digest",
            manifest: id,
            ..Default::default()
        })
        .unwrap();
        db.record_grants(id, &[("z".into(), false), ("a".into(), true)], 2, id)
            .unwrap();
    }
    db.insert_plugin("@a/b", true, false, "missing", 1, 2)
        .unwrap();
    let entries = db.plugin_catalog().unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries[1].version.is_none());
    assert!(entries[1].grants.is_empty());
    for (entry, row) in entries.iter().zip(db.plugins().unwrap()) {
        assert_eq!(entry.plugin, row);
        let id = &row.plugin_id;
        let auth = db.plugin_ui_snapshot(id).unwrap().unwrap();
        assert_eq!(entry.revision, auth.authority.revision);
        assert_eq!(entry.grants, auth.grants);
        assert_eq!(entry.version, db.active_plugin(id).unwrap());
        assert_eq!(
            entry.manifest,
            db.active_plugin_manifest(id, "1.2.3").unwrap()
        );
    }
}
