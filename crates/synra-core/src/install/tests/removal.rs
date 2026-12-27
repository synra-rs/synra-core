use super::{backend, database, manifest, write_source};
use crate::install::{from_directory, recover_installations, uninstall_disabled};
use std::{fs, path::Path};
use synra_plugin_host::verify::HostFacts;
use synra_protocol::PluginId;
use synra_store::SynraDb;

fn setup(root: &Path) -> (SynraDb, PluginId) {
    let source = root.join("source");
    write_source(&source);
    let mut db = database();
    from_directory(
        &mut db,
        &backend(),
        &root.join("plugins"),
        &source,
        1,
        HostFacts::headless(),
    )
    .unwrap();
    (db, PluginId::parse("@acme/hello").unwrap())
}

#[rstest::rstest]
#[case(false)]
#[case(true)]
fn restarting_either_restores_the_live_install_or_finishes_removal(
    #[case] committed: bool,
    #[values(false, true)] obsolete: bool,
) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut db, id) = setup(root);
    let plugins = root.join("plugins");
    let target = plugins.join("acme+hello");
    let pending = root.join(".install-staging/removing-acme+hello");
    if obsolete {
        fs::write(target.join("manifest.json"), obsolete_manifest()).unwrap();
    }
    fs::rename(&target, &pending).unwrap();
    if committed {
        assert!(db.remove_plugin(id.as_str()).unwrap());
        assert!(
            from_directory(
                &mut db,
                &backend(),
                &plugins,
                &root.join("source"),
                2,
                HostFacts::headless()
            )
            .is_err()
        );
    }
    for _ in 0..2 {
        assert!(recover_installations(&db, &plugins).unwrap().is_empty());
        assert_eq!(db.plugin_is_installed(id.as_str()).unwrap(), !committed);
        assert_eq!(target.join("plugin.wasm").is_file(), !committed);
        assert!(!pending.exists());
    }
}

fn obsolete_manifest() -> String {
    manifest().replace(
        r#""title": "Hello""#,
        r#""title": "Hello", "contributes": {"plugin.actions": [{
            "id": "inbox", "title": "Files", "icon": "inbox",
            "platforms": ["mobile"], "command": "host.openInbox"
        }]}"#,
    )
}

#[test]
fn a_retired_action_does_not_prevent_uninstalling_its_owner() {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, id) = setup(dir.path());
    let plugins = dir.path().join("plugins");
    let target = plugins.join("acme+hello");
    let text = obsolete_manifest();
    let error = synra_plugin_api::Manifest::from_json(&text).unwrap_err();
    assert!(error.to_string().contains("inbox"));
    fs::write(target.join("manifest.json"), text).unwrap();

    let removed = uninstall_disabled(&mut db, &plugins, &id).unwrap();
    assert!(removed.cleanup_error.is_none());
    assert!(!db.plugin_is_installed(id.as_str()).unwrap());
    assert!(!target.exists());
}

#[rstest::rstest]
#[case(r#"{"id":"@acme/other"}"#)]
#[case(r#"{"id":"@acme/other","id":"@acme/hello"}"#)]
#[case(r#"{"nested":{"id":"@acme/hello"}}"#)]
#[case(r#"["@acme/hello"]"#)]
#[case(r#"{"id":"@acme/hello","broken":"#)]
fn removal_refuses_uncertain_ownership(#[case] text: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (mut db, id) = setup(dir.path());
    let plugins = dir.path().join("plugins");
    let target = plugins.join("acme+hello");
    fs::write(target.join("manifest.json"), text).unwrap();
    assert!(uninstall_disabled(&mut db, &plugins, &id).is_err());
    assert!(db.plugin_is_installed(id.as_str()).unwrap());
    assert!(target.join("plugin.wasm").is_file());
}

#[test]
fn removal_never_overwrites_an_existing_directory_or_sweeps_another_owner() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut db, id) = setup(root);
    let plugins = root.join("plugins");
    let target = plugins.join("acme+hello");
    let pending = root.join(".install-staging/removing-acme+hello");
    fs::rename(&target, &pending).unwrap();
    fs::create_dir(&target).unwrap();
    assert_eq!(recover_installations(&db, &plugins).unwrap().len(), 1);
    assert!(pending.join("plugin.wasm").is_file());
    assert!(!target.join("plugin.wasm").exists());
    fs::write(
        pending.join("manifest.json"),
        manifest().replace("@acme/hello", "@acme/other"),
    )
    .unwrap();
    assert!(db.remove_plugin(id.as_str()).unwrap());
    assert_eq!(recover_installations(&db, &plugins).unwrap().len(), 1);
    assert!(pending.join("plugin.wasm").is_file());
}

#[test]
fn only_a_disabled_package_can_be_removed_and_a_conflict_is_retryable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut db, id) = setup(root);
    let plugins = root.join("plugins");
    let target = plugins.join("acme+hello");
    db.set_plugin_enabled(id.as_str(), true, 2).unwrap();
    assert!(uninstall_disabled(&mut db, &plugins, &id).is_err());
    assert!(target.join("plugin.wasm").is_file());
    db.set_plugin_enabled(id.as_str(), false, 3).unwrap();
    let collision = root.join(".install-staging/removing-acme+hello");
    fs::write(&collision, b"unrelated").unwrap();
    assert!(uninstall_disabled(&mut db, &plugins, &id).is_err());
    assert_eq!(fs::read(&collision).unwrap(), b"unrelated");
    assert!(db.plugin_is_installed(id.as_str()).unwrap());
    fs::remove_file(collision).unwrap();
    let removed = uninstall_disabled(&mut db, &plugins, &id).unwrap();
    assert!(removed.cleanup_error.is_none());
    assert!(!db.plugin_is_installed(id.as_str()).unwrap());
    assert!(!target.exists());
}
