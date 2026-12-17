//! A status response must never disclose a list or imply absence on malformed input.
#![allow(clippy::expect_used)]
use serde_json::json;
use synra_protocol::session::{PluginQuery, PluginSetup, PluginSummary};

#[test]
fn one_package_can_be_missing_or_installed_without_a_digest() {
    let absent = json!({"pluginId":"@acme/chat", "installation":null});
    let summary: PluginSummary = serde_json::from_value(absent.clone()).expect("missing");
    assert_eq!(serde_json::to_value(summary).expect("encode"), absent);
    let installed = json!({
        "pluginId":"@acme/chat",
        "installation":{"version":"1.2.3","setup":"awaitingConsent"}
    });
    let summary: PluginSummary = serde_json::from_value(installed.clone()).expect("installed");
    assert_eq!(
        summary.installation.as_ref().expect("active").setup,
        PluginSetup::AwaitingConsent
    );
    assert_eq!(serde_json::to_value(summary).expect("encode"), installed);
}

#[test]
fn only_a_valid_scoped_query_is_accepted() {
    for value in [
        json!({}),
        json!({"pluginId":"*"}),
        json!({"plugins":[]}),
        json!({"pluginId":"@acme/chat","includeAll":true}),
    ] {
        assert!(serde_json::from_value::<PluginQuery>(value).is_err());
    }
    let query = json!({"pluginId":"@acme/chat","capability":"platform:control-pointer"});
    let parsed: PluginQuery = serde_json::from_value(query.clone()).expect("query");
    assert_eq!(serde_json::to_value(parsed).expect("encode"), query);
}

#[test]
fn missing_evidence_and_inventory_payloads_are_not_absence() {
    for value in [
        json!({"plugins":[]}),
        json!({"pluginId":"@acme/chat"}),
        json!({"pluginId":"@acme/chat","installation":null,"plugins":[]}),
        json!({"pluginId":"@acme/chat","installation":{"version":"1","setup":"unknown"}}),
    ] {
        assert!(serde_json::from_value::<PluginSummary>(value).is_err());
    }
}
