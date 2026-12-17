use super::{expand, plan, upload_plugin};
use std::path::Path;

fn manifest(version: &str) -> String {
    serde_json::json!({
        "id": "@acme/hello",
        "version": version,
        "title": "Hello",
        "publisher": { "id": "acme" },
        "sdk": { "min": "1.0.0" },
        "wit": synra_plugin_host::host_world(),
        "capabilities": [{ "cap": "log:*" }],
        "runtime": { "headless": { "artifact": "plugin.wasm", "stateful": false } }
    })
    .to_string()
}

fn scratch(label: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("synra-upload-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("a directory");
    path
}

/// Packs a package the way an author would, and returns the index path.
fn packed(root: &Path, version: &str) -> std::path::PathBuf {
    std::fs::write(root.join("manifest.json"), manifest(version)).expect("a manifest");
    std::fs::write(root.join("plugin.wasm"), crate::test_component::component())
        .expect("an artifact");
    let outcome = crate::pack::pack_plugin(&crate::args::PackArgs {
        dir: root.to_path_buf(),
        out: None,
        index: Some(String::new()),
        registry: None,
        dry_run: false,
    })
    .expect("it packs");
    let _ = crate::execute::execute(&outcome, false);
    root.join("dist").join("@acme").join("hello.json")
}

#[test]
fn the_plan_uploads_the_index_and_the_tarball_it_names() {
    let root = scratch("plan");
    let index = packed(&root, "1.0.0");

    let steps = plan(&crate::args::UploadArgs {
        index,
        base: "https://bucket.example/plugins".to_owned(),
        command: "aws s3 cp {file} {url}".to_owned(),
        dry_run: true,
        verify: false,
    })
    .expect("a plan");

    assert_eq!(steps.len(), 2);
    assert_eq!(
        steps.first().expect("the index").url,
        "https://bucket.example/plugins/@acme/hello.json"
    );
    assert_eq!(
        steps.get(1).expect("the tarball").url,
        "https://bucket.example/plugins/@acme/@acme-hello-1.0.0.tgz"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_template_expands_without_a_shell() {
    let file = Path::new("/tmp/a b.tgz");
    let (program, arguments) = expand(
        "aws s3 cp --acl public-read {file} {url}",
        file,
        "https://x/y.tgz",
    )
    .expect("a command");

    assert_eq!(program, "aws");
    // ★ The path with a space is one argument, not two: substitution happens after the split.
    assert_eq!(
        arguments,
        [
            "s3",
            "cp",
            "--acl",
            "public-read",
            "/tmp/a b.tgz",
            "https://x/y.tgz"
        ]
    );
}

#[test]
fn a_template_without_both_placeholders_is_refused() {
    let refused = expand(
        "aws s3 cp {file} s3://bucket/",
        Path::new("x.tgz"),
        "https://x/y.tgz",
    )
    .expect_err("no {url}");
    assert!(
        refused.first().expect("a line").contains("{url}"),
        "{refused:?}"
    );
}

#[test]
fn a_dry_run_runs_nothing_and_says_what_it_would_do() {
    let root = scratch("dry");
    let index = packed(&root, "1.0.0");

    let outcome = upload_plugin(&crate::args::UploadArgs {
        index,
        base: "https://bucket.example/plugins".to_owned(),
        command: "aws s3 cp {file} {url}".to_owned(),
        dry_run: true,
        verify: false,
    });

    let crate::run::Outcome::Reported { lines, code, .. } = outcome else {
        panic!("expected a report");
    };
    assert_eq!(code, 0, "{lines:?}");
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("would run"))
            .count(),
        2
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_dry_run_does_not_read_the_bucket_back() {
    // ★ `--dry-run --verify` uploaded nothing, so there is nothing to verify. The address is unreachable on purpose:
    // a dry run that still fetched would fail here.
    let root = scratch("dry-verify");
    let index = packed(&root, "1.0.0");

    let outcome = upload_plugin(&crate::args::UploadArgs {
        index,
        base: "https://127.0.0.1:1/plugins".to_owned(),
        command: "aws s3 cp {file} {url}".to_owned(),
        dry_run: true,
        verify: true,
    });

    let crate::run::Outcome::Reported { lines, code, .. } = outcome else {
        panic!("expected a report");
    };
    assert_eq!(code, 0, "{lines:?}");
    let _ = std::fs::remove_dir_all(&root);
}
