use super::TemplateKind;

/// The manifest for a scaffold, as the text an author edits.
pub(super) fn manifest_json(
    plugin_id: &str,
    version: &str,
    title: &str,
    kind: TemplateKind,
) -> String {
    // Written as text rather than serialised from a `Manifest`, because this is the file the author reads and edits:
    // field order and indentation are for them, and a serialiser's output would be whatever the struct's order is.
    let blocks = kind.blocks();
    let title = serde_json::Value::String(title.to_owned());
    let capabilities = match kind {
        TemplateKind::Headless => "[]",
        TemplateKind::Native => r#"[{ "cap": "device:list", "optional": true }]"#,
    };
    format!(
        r#"{{
  "$schema": "{schema}",
  "id": "{plugin_id}",
  "version": "{version}",
  "title": {title},
  "description": "A {kind} plugin for Synra.",
  "publisher": {{ "id": "your-publisher-id" }},
  "sdk": {{ "min": "{sdk_version}" }},
  "wit": "synra:plugin@1.0.0",
  {blocks},
  "capabilities": {capabilities}
}}
"#,
        schema = synra_plugin_api::manifest::MANIFEST_SCHEMA,
        sdk_version = synra_plugin_host::SDK_VERSION,
        kind = kind.as_str(),
    )
}

pub(super) fn readme(plugin_id: &str, kind: TemplateKind) -> String {
    let usage = match kind {
        TemplateKind::Headless => {
            "Implement declared actions or events in `src/lib.rs`. This guest requests no permissions."
        }
        TemplateKind::Native => {
            "Open the plugin in Synra after enabling it. The page in `src/view.rs` reads paired devices only with `device:list`. Deny it to test the missing permission state. The counter belongs to the open page."
        }
    };
    format!(
        r"# {plugin_id}

{usage}

## Local build

1. Update the title, publisher and permissions in `manifest.json`.
2. Run `rustup target add wasm32-unknown-unknown`.
3. Run `cargo test` and `synra-plugin build` to write a single Wasm component and manifest in `dist/`.
4. Run `synra-plugin verify --dir dist` and commit `Cargo.lock` for repeatable builds.
5. Run `synra-plugin pack --dir dist --out plugin.synra`. Review the local package in Synra before installing, approving and enabling it.

The generated SDK revision matches this CLI's component contract. Keep signing keys outside your project.
"
    )
}

pub(super) fn gitignore() -> String {
    "target/\n*.wasm\n*.synra\n*.sig\ndist/\n.synra-build*\n".to_owned()
}

pub(super) fn library(kind: TemplateKind) -> String {
    let exports = match kind {
        TemplateKind::Headless => "synra_plugin_sdk::export!(Plugin);",
        TemplateKind::Native => "mod view;\n\nsynra_plugin_sdk::export!(Plugin, views);",
    };
    let base = include_str!("headless.rs").trim_end();
    format!("{base}\n\n{exports}\n")
}
