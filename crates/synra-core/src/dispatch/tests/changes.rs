use super::{PluginSet, Scripted, ScriptedBackend, Work, host, id, load};
use crate::dispatch::plugins::PluginChange;
use parking_lot::Mutex;
use std::sync::Arc;
use synra_plugin_api::view::ViewCall;
use synra_plugin_host::{Backend, CallBudget};

#[test]
fn callbacks_invalidate_only_their_owner_and_reads_do_not_feed_back() {
    let backend = Arc::new(ScriptedBackend::default());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let output = Arc::clone(&calls);
    let mut set = PluginSet::new(Backend::new(Arc::clone(&backend)), host()).with_change_sink(
        Arc::new(move |plugin, change| {
            output.lock().push((plugin.clone(), change));
        }),
    );
    let owner = "@acme/owner";
    let other = "@acme/other";
    load(&mut set, &backend, owner, Scripted::Ok(String::new()));
    load(&mut set, &backend, other, Scripted::Timeout);
    let event = Work::Event {
        event_json: "{}".into(),
    };
    let read = Work::View(ViewCall::Read(1));
    let action = Work::InvokeAction {
        name: "probe".into(),
        args_json: "{}".into(),
    };
    let call = |set: &mut PluginSet, name: &str, work| {
        let budget = CallBudget::from_quota(&synra_plugin_host::quota::Quota::default());
        set.call(&id(name), work, budget, 1).unwrap()
    };
    call(&mut set, owner, &event);
    call(&mut set, owner, &read);
    call(&mut set, other, &action);
    backend.script_for(owner, &event, Scripted::Timeout);
    assert!(call(&mut set, owner, &event).is_misbehaviour());
    backend.script_for(other, &read, Scripted::FuelExhausted);
    assert!(call(&mut set, other, &read).is_misbehaviour());
    assert!(
        set.call(&id("@acme/missing"), &event, CallBudget::unlimited(), 1)
            .is_err()
    );
    assert_eq!(
        *calls.lock(),
        [
            (id(owner), PluginChange::Updated),
            (id(other), PluginChange::Updated),
            (id(owner), PluginChange::Discarded),
            (id(other), PluginChange::Discarded),
        ]
    );
}
