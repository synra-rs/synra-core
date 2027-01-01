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
    first.revalidate(&db).unwrap();
    let installed = first.install(&mut db, &plugins, 2).unwrap();
    assert_eq!(
        fs::read(installed.path.join("plugin.wasm")).unwrap(),
        fs::read(source.join("plugin.wasm")).unwrap()
    );
    assert!(stale.revalidate(&db).is_err());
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
    assert_eq!(
        package_directory(&source, &archive).unwrap_err().stage,
        "manifest"
    );
    assert!(!archive.exists());

    // An old package from another tool must be refused by the reader too.
    use std::io::Write as _;
    let mut zip = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    for name in ["manifest.json", "plugin.wasm", "ui.zip"] {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&fs::read(source.join(name)).unwrap())
            .unwrap();
    }
    drop(zip.finish().unwrap());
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
    assert!(refusal.reason.contains("unknown field") && refusal.reason.contains("ui"));
    assert!(db.plugins().unwrap().is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn received_package_integrity_is_checked_before_extraction() {
    use super::super::PackageSource;
    use crate::transfer::ObjectDigest;

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let archive = root.path().join("received.synra");
    write_source(&source);
    package_directory(&source, &archive).unwrap();
    let bytes = fs::read(&archive).unwrap();
    let digest = ObjectDigest::of(&bytes).as_sri().to_string();
    let size = bytes.len() as u64;
    let db = database();
    let backend = backend();
    let review = |size, digest: &str, scratch: &std::path::Path| {
        PackageSource::Received {
            path: &archive,
            size,
            digest,
        }
        .review(&db, &backend, scratch, 1, HostFacts::desktop())
    };
    for (expected, sri) in [(size + 1, digest.as_str()), (size, "wrong")] {
        let scratch = tempfile::tempdir().unwrap();
        let refusal = review(expected, sri, scratch.path()).unwrap_err();
        assert_eq!(refusal.stage, "integrity");
        assert!(refusal.reason.contains("received package changed"));
        assert!(fs::read_dir(scratch.path()).unwrap().next().is_none());
    }
    let scratch = tempfile::tempdir().unwrap();
    let package = review(size, &digest, scratch.path()).unwrap();
    assert_eq!(package.manifest().id.as_str(), "@acme/hello");
    assert!(db.plugins().unwrap().is_empty());
}

#[test]
fn direct_install_and_review_reject_the_same_downgrade_and_publisher_change() {
    use super::super::{from_package, update_from_package};
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let archive = root.path().join("guest.synra");
    let plugins = root.path().join("plugins");
    let mut db = database();
    let backend = backend();
    write_source(&source);
    package_directory(&source, &archive).unwrap();
    from_package(
        &mut db,
        &backend,
        &plugins,
        &archive,
        1,
        HostFacts::headless(),
    )
    .unwrap();

    for (version, change_publisher) in [("0.9.0", false), ("2.0.0", true)] {
        let mut value: serde_json::Value =
            serde_json::from_str(&manifest_version(version)).unwrap();
        if change_publisher {
            value["publisher"]["id"] = serde_json::json!("@another-author");
        }
        fs::write(source.join("manifest.json"), value.to_string()).unwrap();
        package_directory(&source, &archive).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let review = review_package(
            &db,
            &backend,
            &archive,
            scratch.path(),
            2,
            HostFacts::desktop(),
        )
        .unwrap_err();
        let direct = update_from_package(
            &mut db,
            &backend,
            &plugins,
            &archive,
            2,
            HostFacts::headless(),
        )
        .unwrap_err();
        assert_eq!(review.stage, "review");
        assert_eq!(review.reason, direct.reason);
        assert_eq!(
            db.active_plugin("@acme/hello").unwrap().unwrap().version,
            "1.0.0"
        );
    }
}

#[test]
fn only_manual_review_can_replace_an_active_copy_without_advancing_version() {
    use super::super::PackageSource;
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let archive = root.path().join("guest.synra");
    let plugins = root.path().join("plugins");
    write_source(&source);
    let mut db = database();
    let load = |db: &synra_store::SynraDb, package: PackageSource<'_>| {
        let dir = tempfile::tempdir().unwrap();
        package.review(db, &backend(), dir.path(), 1, HostFacts::desktop())
    };
    package_directory(&source, &archive).unwrap();
    load(&db, PackageSource::Local(&archive))
        .unwrap()
        .install(&mut db, &plugins, 1)
        .unwrap();
    let id = "@acme/hello";
    db.set_plugin_enabled(id, true, 2).unwrap();
    let changed = manifest_version("1.0.0").replace("Hello", "Rebuilt");
    fs::write(source.join("manifest.json"), &changed).unwrap();
    package_directory(&source, &archive).unwrap();
    assert!(load(&db, PackageSource::Local(&archive)).is_err());
    let reviewed = load(&db, PackageSource::Manual(&archive)).unwrap();
    let stale = load(&db, PackageSource::Manual(&archive)).unwrap();
    assert_eq!(reviewed.previous_version(), Some("1.0.0"));
    assert!(db.plugin_authority(id).unwrap().unwrap().enabled);
    let installed = reviewed.install(&mut db, &plugins, 3).unwrap();
    assert_eq!(
        fs::read_to_string(installed.path.join("manifest.json")).unwrap(),
        changed
    );
    let authority = db.plugin_authority(id).unwrap().unwrap();
    assert!(!authority.enabled && !authority.trusted);
    assert!(stale.revalidate(&db).is_err());

    let older = manifest_version("0.8.0");
    fs::write(source.join("manifest.json"), &older).unwrap();
    package_directory(&source, &archive).unwrap();
    assert!(load(&db, PackageSource::Manual(&archive)).is_ok());
    fs::write(
        source.join("manifest.json"),
        older.replace("\"@acme\"", "\"@other\""),
    )
    .unwrap();
    package_directory(&source, &archive).unwrap();
    assert!(load(&db, PackageSource::Manual(&archive)).is_err());
}
