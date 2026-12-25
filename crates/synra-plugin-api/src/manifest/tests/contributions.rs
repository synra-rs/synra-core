use super::{MINIMAL, Manifest, minimal, parse};
use crate::manifest::{ActionCommand, ActionIcon, ActionPlatform, ManifestContext};
use serde_json::{Value, json};

fn document() -> Value {
    let mut doc: Value = serde_json::from_str(MINIMAL).unwrap();
    doc["runtime"]["view"] = json!({"protocol":1,"entry":"main","bindings":["showFiles"]});
    doc["contributes"] = json!({
        "home.actions":[{"id":"transfer","title":"传文件","icon":"arrow-left-right",
            "command":"open","platforms":["mobile"],"defaultVisible":true}],
        "plugin.actions":[{"id":"files","title":"文件","icon":"folder",
            "command":"plugin.invoke","binding":"showFiles","platforms":["desktop","mobile"]}]
    });
    doc["locales"] = json!({"en":{"homeAction":"Transfer","pluginAction":"Files"}});
    doc
}

fn valid(doc: &Value) -> bool {
    Manifest::from_json(&doc.to_string())
        .and_then(|m| m.validate(&ManifestContext::default()))
        .is_ok()
}

#[test]
fn slots_are_localised_navigation_without_share_handlers() {
    let doc = document();
    assert!(valid(&doc));
    let m = parse(&doc.to_string());
    assert!(m.share_handlers.is_empty());
    let (entry, label) = m
        .slot_action(ActionCommand::Open, ActionPlatform::Mobile, "en-US")
        .unwrap();
    assert_eq!(label, "Transfer");
    assert!(entry.default_visible);
    assert_eq!(entry.icon, ActionIcon::ArrowLeftRight);
    assert!(
        m.slot_action(ActionCommand::Open, ActionPlatform::Desktop, "en")
            .is_none()
    );
    let (_, label) = m
        .slot_action(ActionCommand::Invoke, ActionPlatform::Desktop, "zh")
        .unwrap();
    assert_eq!(label, "文件");
    assert_eq!(
        serde_json::to_value(m).unwrap()["contributes"],
        doc["contributes"]
    );
    assert!(
        serde_json::to_value(minimal())
            .unwrap()
            .get("contributes")
            .is_none()
    );
}

#[test]
fn invalid_or_ambiguous_navigation_is_rejected() {
    for (key, value) in [
        ("command", json!("host.openInbox")),
        ("command", json!("run")),
        ("id", json!("a/b")),
        ("icon", json!("../icon.svg")),
        ("title", json!(" ")),
        ("title", json!("a".repeat(65))),
        ("title", json!("line\nbreak")),
        ("platforms", json!(["desktop", "desktop"])),
        ("platforms", json!([])),
        ("platforms", json!(["web"])),
        ("target", json!("@other/plugin")),
    ] {
        let mut doc = document();
        doc["contributes"]["home.actions"][0][key] = value;
        assert!(!valid(&doc), "{key}");
    }
    for bad in [Value::Null, json!("undeclared")] {
        let mut wrong = document();
        wrong["contributes"]["plugin.actions"][0]["binding"] = bad;
        assert!(!valid(&wrong));
    }
    let mut share = document();
    share["runtime"]["view"]["sharedFile"] = json!("other");
    assert!(!valid(&share));
    share["runtime"]["view"]["sharedFile"] = json!("showFiles");
    assert!(valid(&share));
    let mut duplicate = document();
    let first = duplicate["contributes"]["home.actions"][0].clone();
    duplicate["contributes"]["home.actions"] = json!([first, first]);
    assert!(!valid(&duplicate));
    let mut headless = document();
    headless["runtime"] = json!({"headless":{"artifact":"plugin.wasm","stateful":false}});
    assert!(!valid(&headless));
    let mut forged = document();
    forged["locales"]["en"]["pluginAction"] = json!("\u{202e}fake");
    assert!(!valid(&forged));
    let mut wrong = document();
    wrong["contributes"]["plugin.actions"][0]["defaultVisible"] = json!(true);
    assert!(!valid(&wrong));
}
