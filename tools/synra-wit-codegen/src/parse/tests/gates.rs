use super::{Contract, Gate, ParseError, contract};

// ── Gates ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn every_function_gets_its_gate() {
    let contract = contract();
    let table = contract.capability_table();
    assert_eq!(
        table.get("synra:plugin/host#env-sdk-version"),
        Some(&Gate::Ungated)
    );
    assert_eq!(
        table.get("synra:plugin/host#log"),
        Some(&Gate::Capability("log:*".to_owned()))
    );
}

#[test]
fn a_function_with_no_annotation_is_refused_rather_than_defaulted() {
    // ★ The refusal this module exists for. Defaulting to ungated is a hole; defaulting to gated invents a
    // capability nobody chose. Both are worse than an error naming the line.
    let text = "package synra:plugin@1.0.0;\n\ninterface host {\n    sneaky: func() -> string;\n}\n\nworld plugin { import host; }\n";
    match Contract::parse(text) {
        Err(ParseError::UngatedFunction { line, function }) => {
            assert_eq!(line, 4);
            assert_eq!(function, "sneaky");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_capability_with_no_argument_is_not_a_gate() {
    // `@capability` with nothing after it would otherwise be a capability whose string is empty, which the host
    // could never match — a function reachable by nobody, or worse, by whoever owns the empty capability.
    let text = "package synra:plugin@1.0.0;\ninterface host {\n    /// @capability\n    x: func();\n}\nworld plugin { import host; }\n";
    assert!(matches!(
        Contract::parse(text),
        Err(ParseError::UngatedFunction { .. })
    ));
}

#[test]
fn a_comment_between_an_annotation_and_its_function_does_not_drop_the_gate() {
    // The annotation and the function it belongs to are usually adjacent and not always — a multi-paragraph doc
    // comment is the normal case.
    let text = "package synra:plugin@1.0.0;\ninterface host {\n    /// @capability(\"log:*\")\n    ///\n    /// Writes a line, and says why.\n    log: func(message: string);\n}\nworld plugin { import host; }\n";
    let contract = Contract::parse(text).expect("parses");
    assert_eq!(
        contract
            .capability_table()
            .get("synra:plugin/host#log")
            .cloned(),
        Some(Gate::Capability("log:*".to_owned()))
    );
}

#[test]
fn an_unknown_annotation_is_skipped_rather_than_refused() {
    // A note for a reader — `@since`, say — must not make the build fail, or adding one would be a breaking change.
    let text = "package synra:plugin@1.0.0;\ninterface host {\n    /// @since(\"1.1.0\")\n    /// @capability(\"log:*\")\n    log: func(message: string);\n}\nworld plugin { import host; }\n";
    let contract = Contract::parse(text).expect("parses");
    assert_eq!(
        contract
            .capability_table()
            .get("synra:plugin/host#log")
            .cloned(),
        Some(Gate::Capability("log:*".to_owned()))
    );
}

#[test]
fn the_last_annotation_wins() {
    // A function carrying two gates is a mistake, and the one nearest it is what a reader assumes. The alternative
    // is a parse whose result depends on the order of a set.
    let text = "package synra:plugin@1.0.0;\ninterface host {\n    /// @capability(\"a\")\n    /// @capability(\"b\")\n    x: func();\n}\nworld plugin { import host; }\n";
    let contract = Contract::parse(text).expect("parses");
    assert_eq!(
        contract.capability_table().get("synra:plugin/host#x"),
        Some(&Gate::Capability("b".to_owned()))
    );
}
