//! Old page declarations are rejected at parse time, including empty lists.
//! Otherwise a package could claim an interface that the host cannot render.
use super::{MINIMAL, Manifest};
use serde_json::{Value, json};

#[test]
fn web_artifacts_are_refused_with_or_without_a_component_or_view() {
    for with_component in [false, true] {
        for entry in ["index.html", " "] {
            let mut source: Value = serde_json::from_str(MINIMAL).unwrap();
            if !with_component {
                source["runtime"] = json!({});
            }
            source["runtime"]["ui"] = json!({
                "artifact": "ui.zip", "entry": entry, "defaultPage": "undeclared"
            });
            let error = Manifest::from_json(&source.to_string())
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("unknown field") && error.contains("ui"),
                "{error}"
            );
        }
    }
}

#[test]
fn web_pages_are_refused_even_for_an_empty_or_duplicate_list() {
    let home = json!({"key":"home", "title":"Home", "path":"/home"});
    for pages in [json!([]), json!([home]), json!([home, home])] {
        let mut source: Value = serde_json::from_str(MINIMAL).unwrap();
        source["pages"] = pages;
        let error = Manifest::from_json(&source.to_string())
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown field") && error.contains("pages"),
            "{error}"
        );
    }
}
