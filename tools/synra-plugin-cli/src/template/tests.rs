use super::{Scaffold, ScaffoldError, TemplateKind};

fn scaffold(kind: TemplateKind) -> Scaffold {
    Scaffold::new("@synra-plugin/example", "0.1.0", "Example", kind).expect("builds")
}

// ── Every kind produces a valid plugin ────────────────────────────────────────────────────────

#[test]
fn every_template_produces_a_manifest_the_kernel_accepts() {
    // ★ The property that justifies the templates being values. A scaffold that does not validate is the failure
    // an author meets first and cannot diagnose, because they do not yet know what a correct manifest looks like.
    for kind in TemplateKind::all() {
        let scaffold = scaffold(kind);
        let manifest = scaffold
            .validate_manifest()
            .unwrap_or_else(|error| panic!("{} template: {error}", kind.as_str()));
        assert_eq!(
            manifest.id.to_string(),
            "@synra-plugin/example",
            "{}",
            kind.as_str()
        );
        assert_eq!(manifest.version, "0.1.0");
        assert_eq!(manifest.sdk.min, synra_plugin_host::SDK_VERSION);

        let files = scaffold.as_map();
        let cargo = files
            .get("Cargo.toml")
            .expect("a Cargo manifest")
            .parse::<toml_edit::DocumentMut>()
            .expect("valid Cargo TOML");
        assert!(
            cargo
                .get("workspace")
                .is_some_and(toml_edit::Item::is_table)
        );
        let sdk = &cargo["dependencies"]["synra-plugin-sdk"];
        assert_eq!(sdk.as_str(), Some(concat!("=", env!("CARGO_PKG_VERSION"))));
    }
}

#[test]
fn bundled_guest_toolchain_matches_the_workspace() {
    assert_eq!(
        include_str!("guest-toolchain.toml").trim(),
        include_str!("../../../../rust-toolchain.toml").trim()
    );
}

#[test]
fn titles_are_encoded_as_json_data() {
    let title = r#"My "quoted" guest"#;
    let scaffold = Scaffold::new("@acme/test", "0.1.0", title, TemplateKind::Native).unwrap();
    let files = scaffold.as_map();
    let value: serde_json::Value = serde_json::from_str(&files["manifest.json"]).unwrap();
    assert_eq!(value["title"], title);
    scaffold.validate_manifest().unwrap();
}

#[test]
fn every_guest_builds_one_wasm_artifact_without_web_or_gui_dependencies() {
    for kind in TemplateKind::all() {
        let project = scaffold(kind);
        let files = project.as_map();
        assert!(files.contains_key("src/lib.rs"));
        let toolchain = files["rust-toolchain.toml"]
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        assert_eq!(
            toolchain["toolchain"]["targets"]
                .as_array()
                .unwrap()
                .get(0)
                .and_then(toml_edit::Value::as_str),
            Some("wasm32-unknown-unknown")
        );
        assert!(files.keys().all(|path| !path.starts_with("ui/")));
        let manifest = project.validate_manifest().unwrap();
        assert_eq!(
            manifest.runtime.view.is_some(),
            kind == TemplateKind::Native
        );
        let guest = manifest.runtime.headless.unwrap();
        assert_eq!(guest.artifact, "plugin.wasm");
        assert_eq!(guest.stateful, kind == TemplateKind::Native);
        for text in files.values() {
            for word in [
                "npm",
                "index.html",
                "ui.zip",
                "window.synra",
                "__TAURI__",
                "gpui",
            ] {
                assert!(!text.contains(word), "{kind:?} refers to {word}");
            }
        }
    }
}

#[test]
fn the_native_entry_matches_the_view_file_and_permission_it_uses() {
    let files = scaffold(TemplateKind::Native).as_map();
    let manifest: serde_json::Value = serde_json::from_str(&files["manifest.json"]).unwrap();
    assert_eq!(
        manifest["runtime"]["view"],
        serde_json::json!({
            "protocol": 1, "entry": "overview", "bindings": ["increment"]
        })
    );
    assert_eq!(
        manifest["capabilities"],
        serde_json::json!([{"cap":"device:list","optional":true}])
    );
    assert!(files["src/lib.rs"].contains("export!(Plugin, views)"));
    assert!(files["src/view.rs"].contains("host::device_list()"));
}

#[test]
fn the_default_project_needs_no_view_or_permissions() {
    let files = scaffold(TemplateKind::Headless).as_map();
    let manifest: serde_json::Value = serde_json::from_str(&files["manifest.json"]).unwrap();
    assert!(manifest["runtime"].get("view").is_none());
    assert_eq!(manifest["capabilities"], serde_json::json!([]));
    assert!(!files.contains_key("src/view.rs"));
    assert!(files["src/lib.rs"].contains("export!(Plugin)"));
}

// ── The directory ─────────────────────────────────────────────────────────────────────────────

#[test]
fn the_directory_is_the_wire_slug() {
    // A directory named after the raw id would contain a `/` and a scope. The slug is the name the artifact uses
    // everywhere else — the registry, the cache, the log — so the author's directory matches all of them.
    for kind in TemplateKind::all() {
        let scaffold = scaffold(kind);
        assert_eq!(scaffold.directory, "example", "{}", kind.as_str());
        assert!(!scaffold.directory.contains('/'), "{}", scaffold.directory);
        assert!(!scaffold.directory.contains('@'), "{}", scaffold.directory);
    }
}

// ── Refusals ──────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_reserved_scope_is_refused_before_anything_is_written() {
    // The scopes the kernel owns. A plugin called `@synra/...` would be indistinguishable from the kernel's own in
    // a log, and an author who scaffolded one would have to rename across every path and capability string.
    for id in ["@synra/chat", "@core/thing", "@system/x"] {
        let error = Scaffold::new(id, "0.1.0", "X", TemplateKind::Headless)
            .expect_err("a reserved scope is refused");
        assert!(
            matches!(error, ScaffoldError::BadId { .. }),
            "{id}: {error:?}"
        );
    }
}

#[test]
fn an_unusable_id_or_version_is_refused() {
    for id in ["", "chat", "@scope", "@scope/", "not a scope/name"] {
        assert!(
            Scaffold::new(id, "0.1.0", "X", TemplateKind::Headless).is_err(),
            "{id:?} should be refused"
        );
    }
    for version in ["", "1", "1.0", "v1.0.0", "latest"] {
        assert!(
            Scaffold::new("@synra-plugin/x", version, "X", TemplateKind::Headless).is_err(),
            "{version:?} should be refused"
        );
    }
}

#[test]
fn an_empty_title_is_refused() {
    // A plugin with no title is one the user cannot identify in a list, and the manifest requires one.
    for title in ["", "   ", "\t"] {
        assert!(
            Scaffold::new("@synra-plugin/x", "0.1.0", title, TemplateKind::Headless).is_err(),
            "{title:?} should be refused"
        );
    }
}

#[test]
fn the_refusal_says_which_field_and_why() {
    // The message is what an author reads at the moment they are least able to guess.
    let error =
        Scaffold::new("@synra/chat", "0.1.0", "X", TemplateKind::Headless).expect_err("refused");
    let text = error.to_string();
    assert!(text.contains("plugin id"), "{text}");
    assert!(text.len() > 30, "{text}");
}

// ── The files ─────────────────────────────────────────────────────────────────────────────────

#[test]
fn every_kind_writes_a_readme_and_an_ignore_file() {
    // The README is the only place the build command is written down, and the ignore file is what keeps an
    // author's first commit their source rather than their build output.
    for kind in TemplateKind::all() {
        let paths = scaffold(kind).paths();
        assert!(paths.iter().any(|path| path == "README.md"), "{kind:?}");
        assert!(paths.iter().any(|path| path == ".gitignore"), "{kind:?}");
        assert!(paths.iter().any(|path| path == "manifest.json"), "{kind:?}");
    }
}

#[test]
fn the_files_are_sorted_so_the_output_is_stable() {
    // A scaffold whose file order varied would make a test's diff noisy and an author's first commit arbitrary.
    for kind in TemplateKind::all() {
        let paths = scaffold(kind).paths();
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "{kind:?}");
    }
}

#[test]
fn the_readme_names_the_command_that_builds_this_kind() {
    // The one thing an author needs next, and the one thing a template that shared a README between kinds would
    // get wrong.
    for kind in TemplateKind::all() {
        let files = scaffold(kind).as_map();
        let readme = &files["README.md"];
        assert!(readme.contains("synra-plugin build"));
        assert!(readme.contains("synra-plugin verify --dir dist"));
        assert_eq!(readme.contains("src/view.rs"), kind == TemplateKind::Native);
    }
}

#[test]
fn no_scaffolded_file_contains_a_leaked_escape() {
    // ★ Found by reading the output rather than the source: the UI document contained the two characters `\` and
    // `n` in the middle of a JavaScript comment, because a line had been written when the surrounding literal was a
    // normal string and was later moved into a raw one. In a raw string an escape is not an escape — it is text —
    // so what shipped to the author was `...the page can read to\n      // impersonate another.`
    //
    // The scaffold is the first thing a plugin author reads, and a leaked escape in it is the sort of thing that
    // costs a reader five minutes and teaches them the tool is sloppy. It is also invisible in review: the source
    // line looks like a line break until you notice the colouring.
    //
    // Checked over **every** file of every kind rather than just the document, because the mistake is about the
    // literal a line sits in and not about which file it ends up in.
    for kind in TemplateKind::all() {
        for (path, contents) in scaffold(kind).as_map() {
            assert!(
                !contents.contains("\\n") && !contents.contains("\\t"),
                "{kind:?}: {path} contains a leaked escape:\n{contents}"
            );
        }
    }
}

#[test]
fn the_kind_round_trips_through_its_word() {
    for kind in TemplateKind::all() {
        assert!(!kind.as_str().is_empty());
    }
    assert_eq!(TemplateKind::Headless.as_str(), "headless");
    assert_eq!(TemplateKind::Native.as_str(), "native");
}
