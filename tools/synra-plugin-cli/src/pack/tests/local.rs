use super::super::{pack_plugin, write_archive};
use super::{manifest, sign};
use crate::args::PackArgs;
use crate::run::Outcome;
use std::fs;

fn project() -> (tempfile::TempDir, PackArgs) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    fs::write(root.join("manifest.json"), manifest("1.0.0", &["log:*"])).unwrap();
    fs::write(root.join("plugin.wasm"), crate::test_component::component()).unwrap();
    let args = PackArgs {
        out: Some(root.join("plugin.synra")),
        dir: root,
        registry: None,
        index: None,
        dry_run: false,
    };
    (dir, args)
}

#[test]
fn local_archives_only_include_the_planned_files_and_publish_atomically() {
    let (_dir, args) = project();
    fs::write(args.dir.join("private.key"), "private").unwrap();
    fs::write(args.dir.join(".synra-build.json"), "{}").unwrap();
    sign(&args.dir);
    let Outcome::Archive {
        target,
        manifest,
        artifacts,
        signature,
        ..
    } = pack_plugin(&args).unwrap()
    else {
        panic!("missing plan");
    };
    let pack = || write_archive(&target, &manifest, &artifacts, signature.as_deref());
    pack().unwrap();
    let first = fs::read(&target).unwrap();
    let archive = zip::ZipArchive::new(std::io::Cursor::new(&first)).unwrap();
    let names: Vec<_> = archive.file_names().collect();
    assert_eq!(names, ["manifest.json", "plugin.wasm", "signature.json"]);
    pack().unwrap();
    assert_eq!(first, fs::read(&target).unwrap());
    fs::remove_file(args.dir.join("signature.json")).unwrap();
    assert!(pack().is_err(), "losing the signature must fail");
    assert_eq!(first, fs::read(&target).unwrap());
}

#[test]
fn an_unsigned_local_package_is_not_a_registry_tarball() {
    let (_dir, mut args) = project();
    let Outcome::Archive {
        target,
        manifest,
        artifacts,
        signature,
        ..
    } = pack_plugin(&args).unwrap()
    else {
        panic!("missing plan");
    };
    assert!(signature.is_none());
    write_archive(&target, &manifest, &artifacts, None).unwrap();
    let archive = zip::ZipArchive::new(fs::File::open(target).unwrap()).unwrap();
    assert_eq!(archive.len(), 2);
    args.index = Some(String::new());
    assert!(pack_plugin(&args).is_err());
    args.index = None;
    args.registry = Some("https://example.com".into());
    assert!(pack_plugin(&args).is_err());
}

#[test]
fn a_failed_registry_pack_preserves_the_previous_archive_and_inputs() {
    let (dir, _) = project();
    let manifest = dir.path().join("manifest.json");
    let component = dir.path().join("plugin.wasm");
    let target = dir.path().join("plugin.tgz");
    fs::write(&target, b"previous").unwrap();
    let names = ["plugin.wasm".to_owned()];
    assert!(write_archive(&component, &manifest, &names, None).is_err());
    fs::File::create(&component)
        .unwrap()
        .set_len(crate::verify::MAX_WASM_BYTES + 1)
        .unwrap();
    assert!(write_archive(&target, &manifest, &names, None).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"previous");
}
