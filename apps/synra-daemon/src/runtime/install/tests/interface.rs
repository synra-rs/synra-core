use super::*;

#[test]
fn a_web_bundle_is_refused_before_any_files_are_installed() {
    let dir = TempDir::new("install-ui");
    let ui = ui_zip(&[("index.html", b"<!doctype html>")]);
    let source = package(
        dir.path(),
        "source",
        &ui_manifest(&["log:*"], "plugin.wasm", "ui.zip"),
        &[("plugin.wasm", wasm()), ("ui.zip", &ui)],
    );
    let mut db = database();

    let result = from_directory(&mut db, &backend(), &plugins(dir.path()), &source, 1_000);
    assert!(result.is_err());
    assert!(db.plugins().unwrap().is_empty());
    assert!(!plugins(dir.path()).exists());
}
