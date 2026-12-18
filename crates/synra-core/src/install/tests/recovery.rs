use super::{backend, database, manifest_version, write_source};
use crate::install::{from_directory, recover_replacements, update_from_directory};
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
    assert!(recover_replacements(&db, &plugins).unwrap().is_empty());
    assert!(first.path.join("plugin.wasm").is_file());
    assert!(!backup.exists());
    assert!(recover_replacements(&db, &plugins).unwrap().is_empty());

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
    assert!(recover_replacements(&db, &plugins).unwrap().is_empty());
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

    let issues = recover_replacements(&db, &plugins).unwrap();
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
