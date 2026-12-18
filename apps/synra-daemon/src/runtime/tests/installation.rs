use super::{Runtime, plugin_dir};

/// Inventory tests may create a metadata-only row. Execution tests additionally
/// pin the exact fixture bytes before any simulated edit or consent change.
pub(super) fn install(runtime: &Runtime, id: &str, enabled: i64, trusted: i64) {
    let db = runtime.db();
    db.insert_plugin(id, enabled != 0, trusted != 0, "healthy", 100, 200)
        .expect("a plugin row");
    let dir = plugin_dir(&runtime.plugins_dir, id);
    let path = dir.join("manifest.json");
    if !path.exists() {
        return;
    }
    let text = std::fs::read_to_string(path).unwrap();
    let bytes = std::fs::read(dir.join("plugin.wasm")).unwrap_or_default();
    let digest = synra_core::transfer::ObjectDigest::of(&bytes)
        .as_sri()
        .to_string();
    db.record_plugin_version(&synra_store::PluginVersionRecord {
        plugin_id: id,
        version: "1.2.3",
        artifact: "plugin.wasm",
        digest: &digest,
        manifest: &text,
        installed_ms: 100,
        ..Default::default()
    })
    .unwrap();
}
