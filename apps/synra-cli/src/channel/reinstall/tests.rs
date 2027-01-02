use synra_control::{Request, Response};

use crate::args::OutputFormat;

use super::reinstall_with;

fn plugin_entry(id: &str, source: Option<&str>) -> synra_store::PluginEntry {
    synra_store::PluginEntry {
        plugin_id: id.to_owned(),
        version: Some("1.0.0".to_owned()),
        enabled: true,
        source: source.map(ToOwned::to_owned),
        grants: Vec::new(),
    }
}

#[test]
fn restore_sends_one_bound_request_per_source_and_skips_missing_origins() {
    let mut approved = plugin_entry("@acme/a", Some("a.synra"));
    approved.grants.push("log:*".to_owned());
    let entries = vec![
        approved,
        plugin_entry("@acme/b", None),
        plugin_entry("@acme/c", Some("c")),
    ];
    let mut requests = Vec::new();
    let outcome = reinstall_with(entries, Some(OutputFormat::Text), |request| {
        requests.push(request.clone());
        Ok(Response::ok(serde_json::json!({})))
    });
    assert_eq!(
        requests,
        vec![
            Request::PluginReinstall {
                path: "a.synra".into(),
                plugin_id: "@acme/a".into(),
                version: Some("1.0.0".into()),
                granted: vec!["log:*".into()],
                enabled: true,
            },
            Request::PluginReinstall {
                path: "c".into(),
                plugin_id: "@acme/c".into(),
                version: Some("1.0.0".into()),
                granted: vec![],
                enabled: false,
            },
        ]
    );
    let crate::session::CommandOutcome::Lines(lines) = outcome else {
        panic!("unexpected {outcome:?}")
    };
    assert!(lines.iter().any(|line| line.contains("skipped @acme/b")));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("reinstalled @acme/a"))
    );
}

#[test]
fn startup_failure_reports_that_the_installation_committed() {
    let entries = vec![plugin_entry("@acme/a", Some("a.synra"))];
    let outcome = reinstall_with(entries, None, |_| {
        Ok(Response::ok(
            serde_json::json!({"activationError":"guest trapped"}),
        ))
    });
    assert!(
        matches!(outcome, crate::session::CommandOutcome::Failed(message)
        if message.contains("was reinstalled but could not start: guest trapped"))
    );
}

#[test]
fn a_refused_reinstall_stops_and_names_the_plugin() {
    // ★ The kernel's refusal is about one package; reporting it as "@acme/a could not be reinstalled: …" is what lets
    // the user fix the package rather than the whole sequence.
    let entries = vec![plugin_entry("@acme/a", Some("/tmp/packages/a.synra"))];
    let outcome = reinstall_with(entries, Some(OutputFormat::Text), |request| match request {
        Request::PluginReinstall { .. } => Ok(Response::failed(
            "consent",
            "the plugin needs consent",
            false,
        )),
        other => panic!("unexpected request: {other:?}"),
    });
    match outcome {
        crate::session::CommandOutcome::Failed(message) => {
            assert!(message.contains("@acme/a"), "{message}");
            assert!(message.contains("needs consent"), "{message}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}
