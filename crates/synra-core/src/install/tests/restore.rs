use super::{backend, database, write_source};
use crate::install::{package_directory, reinstall};
use synra_plugin_host::verify::HostFacts;

#[test]
fn restore_checks_identity_and_grants_before_replacing_existing_files() {
    let root = tempfile::tempdir().unwrap();
    let plugins = root.path().join("plugins");
    let source = root.path().join("source");
    write_source(&source);
    let mut db = database();
    let backend = backend();
    let restore = |db: &mut synra_store::SynraDb, entry: &synra_store::PluginEntry| {
        reinstall(db, &backend, &plugins, entry, 10, HostFacts::headless())
    };
    let mut entry = synra_store::PluginEntry {
        plugin_id: "@acme/hello".into(),
        version: Some("1.0.0".into()),
        enabled: true,
        grants: vec!["log:*".into()],
        source: Some(source.display().to_string()),
    };
    let installed = restore(&mut db, &entry).unwrap();
    let marker = installed.path.join("old");
    std::fs::write(&marker, "old").unwrap();
    for invalid in [
        synra_store::PluginEntry {
            plugin_id: "@acme/other".into(),
            ..entry.clone()
        },
        synra_store::PluginEntry {
            version: Some("2.0.0".into()),
            ..entry.clone()
        },
        synra_store::PluginEntry {
            grants: vec!["unexpected".into()],
            ..entry.clone()
        },
        synra_store::PluginEntry {
            source: None,
            ..entry.clone()
        },
    ] {
        assert!(restore(&mut db, &invalid).is_err());
        assert!(db.plugin_is_allowed(&entry.plugin_id).unwrap());
        assert!(marker.exists());
    }
    crate::install::writing::faults::fail_next_write(std::io::ErrorKind::StorageFull);
    assert!(restore(&mut db, &entry).is_err());
    assert!(db.plugin_is_allowed(&entry.plugin_id).unwrap());
    assert!(marker.exists());

    let archive = root.path().join("hello.synra");
    package_directory(&source, &archive).unwrap();
    entry.source = Some(archive.display().to_string());
    entry.grants.clear();
    restore(&mut db, &entry).unwrap();
    assert!(!marker.exists());
    assert!(!db.plugin_is_allowed(&entry.plugin_id).unwrap());

    // Importing the database on a fresh machine leaves no directory.
    std::fs::remove_dir_all(&installed.path).unwrap();
    entry.grants.push("log:*".into());
    restore(&mut db, &entry).unwrap();
    assert!(db.plugin_is_allowed(&entry.plugin_id).unwrap());
    assert!(installed.path.join("manifest.json").exists());
}
