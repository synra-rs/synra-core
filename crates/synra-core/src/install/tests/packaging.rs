use super::super::package_directory;
use super::{scratch, write_source};

#[test]
fn packaging_a_native_plugin_omits_unrelated_files_and_private_state() {
    let root = scratch("ui");
    let source = root.join("source");
    write_source(&source);
    std::fs::create_dir_all(source.join("ui")).expect("a ui directory");
    std::fs::write(source.join("ui").join("index.html"), b"<html></html>").expect("a ui file");
    std::fs::write(
        source.join("ui.zip"),
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    )
    .expect("a ui zip");
    std::fs::write(source.join("source.json"), b"private path").unwrap();
    let archive = root.join("hello.synra");
    package_directory(&source, &archive).expect("the package is written");

    let mut zip =
        zip::ZipArchive::new(std::fs::File::open(&archive).expect("the archive")).expect("a zip");
    let mut names: Vec<String> = (0..zip.len())
        .map(|index| zip.by_index(index).expect("an entry").name().to_owned())
        .collect();
    names.sort();

    assert_eq!(names, ["manifest.json", "plugin.wasm"]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn packaging_cannot_replace_a_source_file() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    write_source(&source);
    std::fs::write(source.join("signature.json"), b"signature").unwrap();
    std::fs::write(source.join("source.json"), b"private").unwrap();
    for name in [
        "manifest.json",
        "plugin.wasm",
        "signature.json",
        "source.json",
    ] {
        let input = source.join(".").join(name);
        let before = std::fs::read(&input).unwrap();
        assert_eq!(
            package_directory(&source, &input).unwrap_err().stage,
            "archive"
        );
        assert_eq!(std::fs::read(input).unwrap(), before);
    }
}
