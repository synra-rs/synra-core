use super::*;
use parking_lot::Mutex;

fn execution() -> Arc<context::Execution> {
    Arc::new(context::Execution {
        runtime: RequestId::new(),
        generation: RequestId::new(),
        plugin: PluginId::parse("@test/notes").unwrap(),
        probe: Mutex::default(),
        version: "1.0.0".into(),
        manifest_digest: "test".into(),
    })
}

fn request(target: &Arc<context::Execution>) -> Pending {
    let peer = DeviceId::new();
    Pending {
        event: EventName::parse("_plugin.@test/notes.copy").unwrap(),
        source: Origin::Remote {
            reply: None,
            runtime: target.runtime,
            peer,
            paired_at: 123,
            plugin: target.plugin.clone(),
        },
        from: peer,
        request: RequestId::new(),
        trace: TraceId::new(),
        deadline: Instant::now() + EVENT_TTL,
        bytes: 2,
        payload: serde_json::json!({}),
        cause: context::Cause::root(target.runtime),
    }
}

#[test]
fn direct_event_can_reserve_only_once_and_never_after_return() {
    let target = execution();
    let event = request(&target);
    let _execution = context::enter(target.clone());
    assert!(take_remote(&target.plugin).is_err());
    {
        let _event = enter(&event, &target);
        assert_eq!(current_remote(false).unwrap().peer, event.from);
        assert_eq!(current_remote(false).unwrap().peer, event.from);
        let permission = take_remote(&target.plugin).unwrap();
        assert!(current_remote(false).is_none());
        assert_eq!(permission.peer, event.from);
        assert_eq!(permission.paired_at, 123);
        assert!(take_remote(&target.plugin).is_err());
    }
    drop(enter(&event, &target));
    assert!(take_remote(&target.plugin).is_err());
    assert!(EventName::parse(ACTION_COMPLETED).is_ok());
}

#[test]
fn identity_is_bound_to_execution_and_not_a_payload_field() {
    let target = execution();
    let other = execution();
    let _execution = context::enter(other.clone());
    let event = request(&target);
    let _event = enter(&event, &target);
    assert!(take_remote(&other.plugin).is_err());
}

#[test]
fn local_cross_plugin_and_stale_events_cannot_lend_authority() {
    let target = execution();
    let _execution = context::enter(target.clone());
    let rejected = |event| {
        let _event = enter(event, &target);
        assert!(take_remote(&target.plugin).is_err());
    };
    let mut local = request(&target);
    local.source = Origin::Local(target.clone());
    rejected(&local);
    let mut cross = request(&target);
    if let Origin::Remote { plugin, .. } = &mut cross.source {
        *plugin = PluginId::parse("@test/other").unwrap();
    }
    rejected(&cross);
    let mut expired = request(&target);
    expired.deadline = Instant::now();
    rejected(&expired);
}

#[test]
fn approval_needs_both_the_exact_effect_and_the_subscription() {
    let target = execution();
    let pending = request(&target);
    let mut recipient = Recipient {
        source: target,
        peer: pending.from,
        paired_at: 123,
        revision: 1,
        event: pending.event,
        action: ReviewAction::OpenUrl,
    };
    let watch = "event:subscribe:_plugin.@test/notes.copy";
    let grants = CapabilitySet::parse_all([watch, "platform:open-url"]).unwrap();
    assert!(recipient.authorize(&grants).is_ok());
    assert!(
        recipient
            .authorize(&CapabilitySet::parse_all(["platform:open-url"]).unwrap())
            .is_err()
    );
    recipient.action = ReviewAction::OpenApplication;
    assert!(recipient.authorize(&grants).is_err());
    let apps = CapabilitySet::parse_all([watch, "platform:open-path"]).unwrap();
    assert!(recipient.authorize(&apps).is_ok());
    recipient.action = ReviewAction::WriteClipboard;
    assert!(recipient.authorize(&apps).is_err());
    assert!(recipient.authorize(&grants).is_err());
    let clipboard = CapabilitySet::parse_all([watch, "platform:write-clipboard"]).unwrap();
    assert!(recipient.authorize(&clipboard).is_ok());
    recipient.action = ReviewAction::SimulateKeys;
    for other in [&apps, &grants, &clipboard] {
        assert!(recipient.authorize(other).is_err());
    }
    let keys = CapabilitySet::parse_all([watch, "platform:simulate-keys"]).unwrap();
    assert!(recipient.authorize(&keys).is_ok());
    recipient.action = ReviewAction::ReadSelection;
    let target = format!("device:send:{}", recipient.peer);
    let selection = "platform:read-selection";
    for caps in [
        vec![watch, selection],
        vec![watch, "platform:read-clipboard", &target],
        vec![
            watch,
            selection,
            "device:send:11111111-1111-4111-8111-111111111111",
        ],
    ] {
        assert!(
            recipient
                .authorize(&CapabilitySet::parse_all(caps).unwrap())
                .is_err()
        );
    }
    let allowed = CapabilitySet::parse_all([watch, selection, &target]).unwrap();
    assert!(recipient.authorize(&allowed).is_ok());
    recipient.action = ReviewAction::SendSelection;
    assert!(recipient.authorize(&allowed).is_err());
    let file = "file:transfer:selection";
    let send = "file:transfer:send";
    for missing in [
        vec![watch, &target, "device:list", send],
        vec![watch, &target, "device:list", file],
        vec![watch, "device:list", file, send],
    ] {
        assert!(
            recipient
                .authorize(&CapabilitySet::parse_all(missing).unwrap())
                .is_err()
        );
    }
    let files = CapabilitySet::parse_all([watch, &target, "device:list", file, send]).unwrap();
    assert!(recipient.authorize(&files).is_ok());
    recipient.action = ReviewAction::OpenUrl;
    assert!(recipient.authorize(&keys).is_err());
    assert!(recipient.authorize(&clipboard).is_err());
}
