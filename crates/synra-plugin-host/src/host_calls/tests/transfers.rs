use super::super::CallError;
use super::{Stub, budget, granted, session};

const SEND: &str = "synra:plugin/host#transfer-send";
const SELECTION: &str = "synra:plugin/host#transfer-selection";
const CANCEL: &str = "synra:plugin/host#transfer-cancel";
const STATUS: &str = "synra:plugin/host#transfer-status";

#[test]
fn transfers_take_only_canonical_ids_and_never_interpret_paths_or_metadata() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    let grants = granted(&[
        "file:transfer:send",
        "file:transfer:read",
        "file:transfer:cancel",
    ]);
    let mut calls = session(&host, &grants, &limits, &mut audit);
    for import in [SEND, CANCEL, STATUS] {
        for invalid in [
            "../notes",
            r#"{"target":"a","path":"notes"}"#,
            "00000000-0000-4000-8000-00000000000A",
        ] {
            assert_eq!(
                calls.call(import, invalid).unwrap_err().code,
                CallError::BAD_ARGUMENT
            );
        }
    }
    assert!(host.called().is_empty());
    let ticket = synra_protocol::RequestId::new().to_string();
    let id = calls.call(SEND, &ticket).unwrap();
    assert!(id.parse::<synra_protocol::TransferId>().is_ok());
    calls.call(STATUS, &id).unwrap();
    calls.call(CANCEL, &id).unwrap();
    assert_eq!(
        host.called(),
        ["transfer-send", "transfer-status", "transfer-cancel"]
    );
    assert_eq!(audit.len(), 12);
}

#[test]
fn private_files_never_accept_paths_or_act_while_matching() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    let grants = super::all_capabilities();
    for name in ["list", "info", "import", "export", "reveal", "remove"] {
        let import = format!("synra:plugin/host#file-{name}");
        let mut calls = session(&host, &grants, &limits, &mut audit);
        for bad in ["../shared", r#"{"plugin":"@other/app"}"#] {
            assert_eq!(
                calls.call(&import, bad).unwrap_err().code,
                CallError::BAD_ARGUMENT
            );
        }
        if !matches!(name, "list" | "info") {
            assert_eq!(
                calls.pure().call(&import, "").unwrap_err().code,
                CallError::SIDE_EFFECT_NOT_ALLOWED
            );
        }
    }
    assert!(host.called().is_empty());
}

#[test]
fn ordinary_send_permission_does_not_allow_a_foreground_selection() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    let send = granted(&["file:transfer:send"]);
    let mut calls = session(&host, &send, &limits, &mut audit);
    assert_eq!(
        calls.call(SEND, "foreground").unwrap_err().code,
        CallError::BAD_ARGUMENT
    );
    assert_eq!(
        calls.call(SELECTION, "").unwrap_err().code,
        CallError::CAPABILITY_DENIED
    );
    let selection = granted(&["file:transfer:selection"]);
    let mut limited = session(&host, &selection, &limits, &mut audit);
    assert_eq!(
        limited.call(SELECTION, "").unwrap_err().code,
        CallError::CAPABILITY_DENIED
    );
    assert!(host.called().is_empty());
    let both = granted(&["file:transfer:selection", "file:transfer:send"]);
    let mut full = session(&host, &both, &limits, &mut audit);
    assert!(
        full.call(SELECTION, "")
            .unwrap()
            .parse::<synra_protocol::RequestId>()
            .is_ok()
    );
    assert_eq!(host.called(), ["transfer-selection"]);
}

#[test]
fn reading_does_not_grant_control_and_matching_cannot_change_a_transfer() {
    let host = Stub::default();
    let limits = budget();
    let mut audit = Vec::new();
    let read = granted(&["file:transfer:read"]);
    let send = granted(&["file:transfer:send"]);
    let control = granted(&["file:transfer:send", "file:transfer:cancel"]);
    let id = synra_protocol::TransferId::new().to_string();
    assert_eq!(
        session(&host, &send, &limits, &mut audit)
            .call(CANCEL, &id)
            .unwrap_err()
            .code,
        CallError::CAPABILITY_DENIED
    );
    for import in [SEND, CANCEL, SELECTION] {
        let mut limited = session(&host, &read, &limits, &mut audit);
        assert_eq!(
            limited.call(import, &id).unwrap_err().code,
            CallError::CAPABILITY_DENIED
        );
        let mut pure = session(&host, &control, &limits, &mut audit).pure();
        assert_eq!(
            pure.call(import, &id).unwrap_err().code,
            CallError::SIDE_EFFECT_NOT_ALLOWED
        );
    }
    let mut limited = session(&host, &send, &limits, &mut audit);
    assert_eq!(
        limited.call(STATUS, &id).unwrap_err().code,
        CallError::CAPABILITY_DENIED
    );
    assert!(host.called().is_empty());
}
