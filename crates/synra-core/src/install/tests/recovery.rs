use super::{backend, database, manifest_version, write_source};
use crate::install::{from_directory, recover_installations, update_from_directory};
use std::fs;
use synra_plugin_host::verify::HostFacts;

#[test]
fn a_retry_cannot_destroy_the_only_committed_copy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let plugins = root.join("plugins");
    let source = root.join("source");
    write_source(&source);
    let mut db = database();
    let first = from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        1,
        HostFacts::headless(),
    )
    .unwrap();
    let backup = root.join(".install-staging/previous-@acme_hello");
    fs::rename(&first.path, &backup).unwrap();
    fs::write(source.join("manifest.json"), manifest_version("2.0.0")).unwrap();

    let result = update_from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        2,
        HostFacts::headless(),
    );
    assert!(result.is_err());
    assert!(
        backup.join("plugin.wasm").is_file(),
        "lost the only committed component"
    );
    assert!(recover_installations(&db, &plugins).unwrap().is_empty());
    assert!(first.path.join("plugin.wasm").is_file());
    assert!(!backup.exists());
    assert!(recover_installations(&db, &plugins).unwrap().is_empty());

    // The next attempt commits, then dies before deleting its old copy.
    update_from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        3,
        HostFacts::headless(),
    )
    .unwrap();
    write_source(&backup);
    assert!(recover_installations(&db, &plugins).unwrap().is_empty());
    assert!(!backup.exists());
    assert_eq!(
        fs::read_to_string(first.path.join("manifest.json")).unwrap(),
        manifest_version("2.0.0")
    );
}

#[rstest::rstest]
#[case(false)]
#[case(true)]
fn interruption_after_both_renames_checks_the_committed_digest(#[case] damaged: bool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let plugins = root.join("plugins");
    let source = root.join("source");
    write_source(&source);
    let mut db = database();
    let first = from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        1,
        HostFacts::headless(),
    )
    .unwrap();
    let backup = root.join(".install-staging/previous-@acme_hello");
    fs::rename(&first.path, &backup).unwrap();
    write_source(&first.path);
    fs::write(first.path.join("manifest.json"), manifest_version("2.0.0")).unwrap();
    if damaged {
        fs::write(backup.join("plugin.wasm"), b"unexpected").unwrap();
    }

    let issues = recover_installations(&db, &plugins).unwrap();
    if damaged {
        assert_eq!(issues.len(), 1);
        assert!(backup.join("plugin.wasm").exists());
        assert_eq!(
            fs::read_to_string(first.path.join("manifest.json")).unwrap(),
            manifest_version("2.0.0")
        );
    } else {
        assert!(issues.is_empty());
        assert!(!backup.exists());
        assert_eq!(
            fs::read_to_string(first.path.join("manifest.json")).unwrap(),
            manifest_version("1.0.0")
        );
        assert_eq!(fs::read_dir(&plugins).unwrap().count(), 1);
    }
    let active = db.active_plugin("@acme/hello").unwrap().unwrap();
    assert_eq!(active.version, "1.0.0");
}

#[test]
fn discovery_cannot_turn_an_uncommitted_first_install_into_an_installed_row() {
    let dir = tempfile::tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    let target = plugins.join("acme+hello");
    let staging = dir.path().join(".install-staging");
    fs::create_dir(&staging).unwrap();
    let marker = crate::install::recovery::initial::begin(
        &staging,
        "@acme/hello",
        &manifest_version("1.0.0"),
    )
    .unwrap();
    write_source(&target);
    let mut db = database();
    let found = crate::plugin::record_discovered_plugins(&db, &plugins, 1);
    assert!(found.iter().any(|entry| entry.problem.is_some()));
    assert!(db.plugins().unwrap().is_empty());
    assert!(recover_installations(&db, &plugins).unwrap().is_empty());
    assert!(!marker.exists() && !target.exists());
    assert!(
        fs::read_dir(&staging)
            .unwrap()
            .flatten()
            .any(|entry| entry.path().join("package/plugin.wasm").is_file())
    );

    let source = dir.path().join("source");
    write_source(&source);
    from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        2,
        HostFacts::headless(),
    )
    .unwrap();
    let leftover = crate::install::recovery::initial::begin(
        &staging,
        "@acme/hello",
        &manifest_version("1.0.0"),
    )
    .unwrap();
    assert!(recover_installations(&db, &plugins).unwrap().is_empty());
    assert!(!leftover.exists());
    assert!(target.join("plugin.wasm").is_file());
    assert!(db.plugin_is_installed("@acme/hello").unwrap());
}

#[test]
fn an_unrelated_target_is_not_moved_or_discovered() {
    let root = tempfile::tempdir().unwrap();
    let plugins = root.path().join("plugins");
    let target = plugins.join("acme+hello");
    let staging = root.path().join(".install-staging");
    fs::create_dir(&staging).unwrap();
    let marker = crate::install::recovery::initial::begin(
        &staging,
        "@acme/hello",
        &manifest_version("2.0.0"),
    )
    .unwrap();
    write_source(&target);
    let db = database();
    assert!(recover_installations(&db, &plugins).is_err());
    assert!(marker.exists() && target.exists());
    let _ = crate::plugin::record_discovered_plugins(&db, &plugins, 1);
    assert!(db.plugins().unwrap().is_empty());
}

#[test]
fn a_broken_marker_does_not_strand_an_unrelated_update() {
    let dir = tempfile::tempdir().unwrap();
    let plugins = dir.path().join("plugins");
    let source = dir.path().join("source");
    write_source(&source);
    let mut db = database();
    let first = from_directory(
        &mut db,
        &backend(),
        &plugins,
        &source,
        1,
        HostFacts::headless(),
    )
    .unwrap();
    let staging = dir.path().join(".install-staging");
    fs::write(staging.join("install-other+app.json"), b"{").unwrap();
    fs::rename(&first.path, staging.join("previous-@acme_hello")).unwrap();
    assert!(recover_installations(&db, &plugins).is_err());
    assert!(first.path.join("plugin.wasm").is_file());
    assert!(staging.join("install-other+app.json").exists());
}
