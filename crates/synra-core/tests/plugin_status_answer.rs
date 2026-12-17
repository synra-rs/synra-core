//! A peer can only ask for one installation. Never expose the grant list or silently authorize.
#![allow(clippy::expect_used)]

use synra_core::messaging::plugin_status_request;
use synra_core::plugin_sync::{StatusError, answer_plugin_status, local_status};
use synra_protocol::ids::{DeviceId, PluginId, TraceId};
use synra_protocol::session::{PluginQuery, PluginSetup};
use synra_store::{Paired, PluginVersionRecord, SynraDb};

fn with_a_plugin(version: &str, digest: &str, enabled: bool) -> SynraDb {
    let mut db = SynraDb::open_in_memory().expect("an in-memory database");
    db.migrate().expect("migrates");
    db.insert_plugin("@acme/hello", enabled, true, "installed", 1_000, 1_000)
        .expect("a plugin");
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/hello",
        version,
        artifact: "plugin.wasm",
        digest,
        manifest: "{}",
        installed_ms: 1_000,
        ..Default::default()
    })
    .expect("a version");
    db
}

const CAP: &str = "platform:control-pointer";

fn query() -> PluginQuery {
    PluginQuery {
        plugin_id: PluginId::parse("@acme/hello").expect("id"),
        capability: Some(CAP.to_owned()),
    }
}

#[test]
fn permission_and_activation_follow_live_decisions() {
    let db = with_a_plugin("1.2.3", "sha256-abc", false);
    let query = query();
    let id = query.plugin_id.as_str();
    let setup = || {
        local_status(&db, &query)
            .expect("status")
            .installation
            .expect("package")
            .setup
    };
    assert_eq!(setup(), PluginSetup::Disabled);
    db.set_plugin_enabled(id, true, 2_000).expect("enable");
    assert_eq!(setup(), PluginSetup::PermissionRequired);
    db.record_grants(id, &[(CAP.to_owned(), true)], 2_100, "test")
        .expect("allow");
    assert_eq!(setup(), PluginSetup::Enabled);
    db.record_grants(id, &[(CAP.to_owned(), false)], 2_200, "test")
        .expect("deny");
    assert_eq!(setup(), PluginSetup::PermissionRequired);
    db.set_plugin_trusted(id, false, 2_300).expect("review");
    assert_eq!(setup(), PluginSetup::AwaitingConsent);
}

#[test]
fn a_plugin_without_an_active_version_is_absent() {
    let mut db = SynraDb::open_in_memory().expect("opens");
    db.migrate().expect("migrate");
    db.insert_plugin("@acme/hello", true, true, "installed", 1_000, 1_000)
        .expect("plugin");
    assert!(
        local_status(&db, &query())
            .expect("status")
            .installation
            .is_none()
    );
}

#[test]
fn arbitrary_or_wildcard_permissions_are_rejected() {
    for name in ["", "platform:*", "not-a-capability"] {
        let query = PluginQuery {
            capability: Some(name.to_owned()),
            ..query()
        };
        assert!(matches!(
            local_status(&with_a_plugin("1", "", true), &query),
            Err(StatusError::Invalid)
        ));
    }
}

#[test]
fn only_a_paired_device_can_read_one_status_and_no_other_grants_or_packages() {
    let db = with_a_plugin("1.2.3", "sha256-abc", true);
    db.insert_plugin("@acme/private", true, true, "installed", 1_000, 1_000)
        .expect("plugin");
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: "@acme/private",
        version: "9",
        artifact: "other.wasm",
        digest: "private",
        manifest: "{}",
        installed_ms: 1_000,
        ..Default::default()
    })
    .expect("private version");
    db.record_grants(
        "@acme/hello",
        &[("device:list".to_owned(), true)],
        1_000,
        "test",
    )
    .expect("grant");
    let asker = DeviceId::new();
    let answerer = DeviceId::new();
    let request =
        plugin_status_request(&query(), asker, answerer, TraceId::new(), 1_000).expect("request");
    let answer = || answer_plugin_status(&db, &request, answerer, 1_100);
    let row = Paired {
        device_id: asker.to_string(),
        display_name: "Phone".to_owned(),
        platform: "android".to_owned(),
        features: "[]".to_owned(),
        paired_at_ms: 1_000,
        address: None,
    };
    assert!(matches!(answer(), Err(StatusError::Unpaired)));
    db.pair_device(&row).expect("pair");
    let response = answer().expect("reply");
    let body: serde_json::Value =
        serde_json::from_str(response.payload_str().expect("payload")).expect("json");
    assert_eq!(
        body,
        serde_json::json!({
            "pluginId":"@acme/hello",
            "installation":{"version":"1.2.3","digest":"sha256-abc","setup":"permissionRequired"}
        })
    );
    db.block_device(&row).expect("block");
    assert!(matches!(answer(), Err(StatusError::Unpaired)));
    db.unpair_device(&row.device_id).expect("forget");
    assert!(matches!(answer(), Err(StatusError::Unpaired)));
}
