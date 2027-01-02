use super::{PluginVersionRecord, SynraDb};

#[test]
fn the_active_version_names_its_signer() {
    // ★ The version row knew what bytes ran and nothing about who signed them; revocation and a safe automatic update
    // both need the key, not only the publisher name.
    let mut db = SynraDb::open_in_memory().expect("an in-memory database");
    db.migrate().expect("migrates");
    db.insert_plugin("@acme/hello", true, true, "active", 1_000, 1_000)
        .expect("a plugin");
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/hello",
        version: "1.2.3",
        artifact: "plugin.wasm",
        digest: "sha256-abc",
        manifest: "{}",
        signer: Some(crate::PluginSigner {
            publisher_id: "@acme",
            fingerprint: "AB12 CD34 EF56 7890",
            pubkey: "public-key",
        }),
        installed_ms: 1_000,
    })
    .expect("a recorded version");

    let active = db
        .active_plugin("@acme/hello")
        .expect("a read")
        .expect("an active version");

    assert_eq!(active.publisher_id.as_deref(), Some("@acme"));
    assert_eq!(active.fingerprint.as_deref(), Some("AB12 CD34 EF56 7890"));
}

#[test]
fn only_active_versions_signed_by_a_key_are_named() {
    // ★ The old version of a plugin is still on disk for rollback; it is not what is running, so revoking its key must
    // not name the plugin. The query is the index this migration exists for.
    let mut db = SynraDb::open_in_memory().expect("an in-memory database");
    db.migrate().expect("migrates");
    for plugin in ["@acme/one", "@acme/two"] {
        db.insert_plugin(plugin, true, true, "active", 1_000, 1_000)
            .expect("a plugin");
    }
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/one",
        version: "1.0.0",
        manifest: "{}",
        signer: Some(crate::PluginSigner {
            publisher_id: "@acme",
            fingerprint: "KEY A",
            pubkey: "public-key-A",
        }),
        installed_ms: 1_000,
        ..Default::default()
    })
    .expect("one");
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/two",
        version: "1.0.0",
        manifest: "{}",
        signer: Some(crate::PluginSigner {
            publisher_id: "@acme",
            fingerprint: "KEY B",
            pubkey: "public-key-B",
        }),
        installed_ms: 1_000,
        ..Default::default()
    })
    .expect("two, first");
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/two",
        version: "2.0.0",
        manifest: "{}",
        signer: Some(crate::PluginSigner {
            publisher_id: "@acme",
            fingerprint: "KEY A",
            pubkey: "public-key-A",
        }),
        installed_ms: 2_000,
        ..Default::default()
    })
    .expect("two, second");

    assert_eq!(
        db.active_plugins_by_fingerprint("KEY A").expect("a read"),
        vec!["@acme/one".to_owned(), "@acme/two".to_owned()]
    );
    assert!(
        db.active_plugins_by_fingerprint("KEY B")
            .expect("a read")
            .is_empty(),
        "the inactive version's signer names nothing"
    );
}
