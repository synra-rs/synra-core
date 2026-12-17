use std::fs;

use synra_plugin_host::verify::HostFacts;

use super::super::{package_directory, review_package};
use super::{backend, database, manifest_version, scratch, write_source};

#[test]
fn review_owns_the_verified_bytes_and_rejects_a_second_stale_commit() {
    let root = scratch("review");
    let source = root.join("source");
    let archive = root.join("guest.synra");
    let plugins = root.join("plugins");
    write_source(&source);
    package_directory(&source, &archive).unwrap();
    let mut db = database();
    let review = |name: &str| {
        let scratch = root.join(name);
        fs::create_dir(&scratch).unwrap();
        review_package(&db, &backend(), &archive, &scratch, 1, HostFacts::desktop()).unwrap()
    };
    let first = review("first");
    let stale = review("stale");
    assert!(db.plugins().unwrap().is_empty());
    assert!(first.previous_version().is_none());
    fs::write(&archive, b"replaced after inspection").unwrap();
    fs::write(root.join("first/plugin.wasm"), b"also replaced").unwrap();
    let installed = first.install(&mut db, &plugins, 2).unwrap();
    assert_eq!(
        fs::read(installed.path.join("plugin.wasm")).unwrap(),
        fs::read(source.join("plugin.wasm")).unwrap()
    );
    assert!(stale.install(&mut db, &plugins, 3).is_err());
    let authority = db.plugin_authority("@acme/hello").unwrap().unwrap();
    assert!(!authority.enabled && !authority.trusted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn web_packages_are_refused_even_when_they_have_a_component() {
    let root = scratch("web");
    let source = root.join("source");
    let archive = root.join("guest.synra");
    let directory = root.join("review");
    fs::create_dir_all(&directory).unwrap();
    write_source(&source);
    let mut value: serde_json::Value = serde_json::from_str(&manifest_version("1.0.0")).unwrap();
    value["runtime"]["ui"] = serde_json::json!({"artifact":"ui.zip","entry":"index.html"});
    fs::write(source.join("manifest.json"), value.to_string()).unwrap();
    fs::write(source.join("ui.zip"), b"not accessed").unwrap();
    package_directory(&source, &archive).unwrap();
    let db = database();
    let refusal = review_package(
        &db,
        &backend(),
        &archive,
        &directory,
        1,
        HostFacts::desktop(),
    )
    .unwrap_err();
    assert_eq!(refusal.stage, "runtime");
    assert!(db.plugins().unwrap().is_empty());
    fs::remove_dir_all(root).unwrap();
}
