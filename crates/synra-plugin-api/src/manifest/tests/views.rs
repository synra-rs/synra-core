use super::{MINIMAL, parse};
use crate::manifest::ManifestContext;
use serde_json::json;

#[test]
fn a_native_entry_and_its_local_bindings_are_distinct_from_actions() {
    let mut document: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    document["runtime"]["view"] = json!({"entry":"main","bindings":["increment"]});
    let manifest = parse(&document.to_string());
    manifest.validate(&ManifestContext::default()).unwrap();
    assert!(manifest.actions.is_empty());
    let view = manifest.runtime.view.unwrap();
    assert_eq!(view.entry, "main");
    assert_eq!(view.bindings, ["increment"]);
    document["runtime"]["ui"] = json!({"artifact":"ui.zip","entry":"index.html"});
    assert!(
        parse(&document.to_string())
            .validate(&ManifestContext::default())
            .is_err()
    );
}

#[test]
fn entry_and_event_names_are_bounded_literals() {
    let mut document: serde_json::Value = serde_json::from_str(MINIMAL).unwrap();
    for view in [
        json!({"entry":"bad/name"}),
        json!({"entry":"main","bindings":["duplicate","duplicate"]}),
        json!({"entry":"main","bindings":["device:send"]}),
        json!({"entry":"main","bindings":["*"]}),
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
        document["runtime"]["view"] = json!({"entry":"main","bindings":bindings});
        assert_eq!(
            parse(&document.to_string())
                .validate(&ManifestContext::default())
                .is_ok(),
            count <= 64
        );
    }
}
