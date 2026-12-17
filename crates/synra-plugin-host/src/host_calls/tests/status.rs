use super::super::CallError;
use super::{Stub, budget, granted, session};

const IMPORT: &str = "synra:plugin/host#device-plugin-status";
const TARGET: &str = "device:send:00000000-0000-4000-8000-000000000001";
const REQUEST: &str =
    r#"{"target":"00000000-0000-4000-8000-000000000001","capability":"platform:simulate-keys"}"#;

#[test]
fn probing_requires_both_list_and_send_to_the_exact_peer() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    for grants in [
        granted(&["device:list"]),
        granted(&[TARGET]),
        granted(&[
            "device:list",
            "device:send:00000000-0000-4000-8000-000000000002",
        ]),
    ] {
        let mut calls = session(&host, &grants, &limits, &mut audit);
        assert_eq!(
            calls.call(IMPORT, REQUEST).unwrap_err().code,
            CallError::CAPABILITY_DENIED
        );
    }
    let grants = granted(&["device:list", TARGET]);
    let mut calls = session(&host, &grants, &limits, &mut audit);
    let forged = REQUEST.replace("target", r#"pluginId":"@other/guest","target"#);
    assert_eq!(
        calls.call(IMPORT, &forged).unwrap_err().code,
        CallError::BAD_ARGUMENT
    );
    let ticket = calls.call(IMPORT, REQUEST).unwrap();
    assert!(ticket.parse::<synra_protocol::RequestId>().is_ok());
    assert_eq!(host.called(), ["device-plugin-status"]);
    assert_eq!(audit.len(), 5);
}

#[test]
fn matching_a_share_cannot_probe_a_device() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    let grants = granted(&["device:list", "device:send:*"]);
    let mut calls = session(&host, &grants, &limits, &mut audit).pure();
    assert_eq!(
        calls.call(IMPORT, REQUEST).unwrap_err().code,
        CallError::SIDE_EFFECT_NOT_ALLOWED
    );
    assert!(host.called().is_empty());
}
