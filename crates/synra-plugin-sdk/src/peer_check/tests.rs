use super::{PeerCheck, State, ViewEffect};
use serde_json::{Value, json};

fn waiting() -> PeerCheck {
    PeerCheck {
        title: "Sample",
        permissions: &[],
        peer: "peer".into(),
        ticket: "request".into(),
        deadline: 6000,
        expires: 59000,
        operation: None,
        state: State::Waiting,
    }
}

fn missing() -> Value {
    json!({
        "event": "_synra.plugin.status.checked",
        "from": "peer",
        "requestId": "request",
        "payload": { "status": "missing" }
    })
}

#[test]
fn only_one_matching_private_absence_can_request_a_review() {
    let mut check = waiting();
    for (key, bad) in [
        ("from", json!("other")),
        ("requestId", json!("previous")),
        ("event", json!("business")),
        ("senderPluginId", json!("other")),
        ("senderPluginId", Value::Null),
        ("payload", json!({"status":"missing","error":"offline"})),
    ] {
        let mut event = missing();
        event[key] = bad;
        assert!(!check.receive(&event, 1));
    }
    assert!(check.receive(&missing(), 2));
    assert!(!check.receive(&missing(), 3));
    assert!(check.interact("other", 122, "syncPlugin").is_err());
    assert!(matches!(check.sync(4), ViewEffect::RequestSync(id) if id == b"request"));
    assert!(matches!(check.sync(5), ViewEffect::Refresh));
}

#[test]
fn timeouts_errors_and_expired_offers_never_request_sync() {
    let mut pending = waiting();
    assert!(!pending.receive(&missing(), 6000));
    assert!(matches!(pending.sync(6001), ViewEffect::Refresh));
    let mut old = waiting();
    assert!(old.receive(&missing(), 100));
    assert!(matches!(old.sync(59000), ViewEffect::Refresh));
    let mut failed = waiting();
    let mut error = missing();
    error["payload"] = json!({"error":"offline"});
    assert!(failed.receive(&error, 1));
    assert!(matches!(failed.sync(2), ViewEffect::Refresh));
}

#[test]
fn single_permission_checks_directly_and_never_implies_execution() {
    let key = ("按键", "platform:simulate-keys");
    assert_eq!(PeerCheck::initial(&[key]), Some(key));
    assert!(PeerCheck::initial(&[key, ("链接", "platform:open-url")]).is_none());
    let mut check = waiting();
    check.operation = Some(key.0);
    let mut reply = missing();
    reply["payload"]["status"] = json!("enabled");
    assert!(check.receive(&reply, 20));
    assert!(matches!(check.state, State::Notice(s) if s.contains("仍需")));
    let mut nodes = vec![];
    check.render(&mut nodes);
    assert_eq!(
        nodes.iter().map(|n| n.id).collect::<Vec<_>>(),
        [121, 25, 120]
    );
    assert!(check.interact("peer", 122, "syncPlugin").is_err());
}
