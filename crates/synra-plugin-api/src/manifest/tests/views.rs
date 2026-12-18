use super::{MINIMAL, parse};
use crate::manifest::ManifestContext;
use serde_json::json;

#[test]
fn only_known_protocols_and_distinct_role_specific_components_are_accepted() {
    let mut document: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    for invalid in [
        json!({"entry":"main"}),
        json!({"protocol":2,"entry":"main"}),
        json!({"protocol":"1","entry":"main"}),
        json!({"protocol":1,"entry":"main","components":{"web":["grid"]}}),
        json!({"protocol":1,"entry":"main","components":{"mobile":["html"]}}),
        json!({"protocol":1,"entry":"main","components":{"desktop":["grid","grid"]}}),
    ] {
        document["runtime"]["view"] = invalid;
        assert!(super::Manifest::from_json(&document.to_string()).is_err());
    }
    let valid = json!({
        "protocol":1, "entry":"main", "bindings":[],
        "components":{"desktop":["grid"], "mobile":["grid","editText","selectFile","gestureSurface"]}
    });
    document["runtime"]["view"] = valid.clone();
    let view = parse(&document.to_string()).runtime.view.unwrap();
    assert_eq!(serde_json::to_value(view).unwrap(), valid);
}

#[test]
fn a_native_entry_and_its_local_bindings_are_distinct_from_actions() {
    let mut document: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    document["runtime"]["view"] = json!({"protocol":1,"entry":"main","bindings":["increment"]});
    let manifest = parse(&document.to_string());
    manifest.validate(&ManifestContext::default()).unwrap();
    assert!(manifest.actions.is_empty());
    let view = manifest.runtime.view.unwrap();
    assert_eq!(view.entry, "main");
    assert_eq!(view.bindings, ["increment"]);
    document["runtime"]["ui"] = json!({"artifact":"ui.zip","entry":"index.html"});
    assert!(super::Manifest::from_json(&document.to_string()).is_err());
}

#[test]
fn entry_and_event_names_are_bounded_literals() {
    let mut document: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    for view in [
        json!({"protocol":1,"entry":"bad/name"}),
        json!({"protocol":1,"entry":"main","bindings":["duplicate","duplicate"]}),
        json!({"protocol":1,"entry":"main","bindings":["device:send"]}),
        json!({"protocol":1,"entry":"main","bindings":["*"]}),
    ] {
        document["runtime"]["view"] = view;
        assert!(
            parse(&document.to_string())
                .validate(&ManifestContext::default())
                .is_err()
        );
    }
    for count in [0, 63, 64, 65] {
        let bindings: Vec<_> = (0..count).map(|i| format!("button{i}")).collect();
        document["runtime"]["view"] = json!({"protocol":1,"entry":"main","bindings":bindings});
        assert_eq!(
            parse(&document.to_string())
                .validate(&ManifestContext::default())
                .is_ok(),
            count <= 64
        );
    }
}
