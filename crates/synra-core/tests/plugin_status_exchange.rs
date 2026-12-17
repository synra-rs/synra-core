//! The status request and reply share a trace, plugin and request id.
#![allow(clippy::expect_used, clippy::indexing_slicing)]
use synra_core::messaging::{plugin_status_request, plugin_status_response};
use synra_protocol::ids::{DeviceId, PluginId, TraceId};
use synra_protocol::session::{PluginQuery, PluginSummary};

#[test]
fn the_request_is_scoped_and_the_response_replies_to_it() {
    let query = PluginQuery {
        plugin_id: PluginId::parse("@acme/hello").expect("id"),
        capability: None,
    };
    let asker = DeviceId::new();
    let answerer = DeviceId::new();
    let request =
        plugin_status_request(&query, asker, answerer, TraceId::new(), 1_000).expect("request");
    let status = PluginSummary {
        plugin_id: query.plugin_id,
        installation: None,
    };
    let response = plugin_status_response(&request, answerer, &status, 1_100).expect("reply");
    let sent = serde_json::to_value(&request).expect("request");
    let answered = serde_json::to_value(&response).expect("answer");
    assert_eq!(sent["event"], "_synra.plugin.status.request");
    assert_eq!(
        sent["payload"],
        serde_json::json!({"pluginId":"@acme/hello"})
    );
    assert_eq!(answered["event"], "_synra.plugin.status.response");
    assert_eq!(answered["replyTo"], sent["requestId"]);
    assert_eq!(answered["from"], sent["target"]);
    assert_eq!(answered["target"], sent["from"]);
    assert_eq!(answered["traceId"], sent["traceId"]);
    assert_eq!(
        serde_json::from_value::<PluginSummary>(answered["payload"].clone()).expect("status"),
        status
    );
}
