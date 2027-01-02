use super::*;
use synra_plugin_host::{RECYCLE_AFTER_CALLS, Scripted, ScriptedBackend, Work, quota::Quota};

fn fixture(policy: InstancePolicy) -> (PluginSet, PluginId, Work) {
    let backend = ScriptedBackend::new();
    let work = Work::CanHandle {
        item_json: "{}".to_owned(),
    };
    backend.script(
        &Work::Event {
            event_json: "{}".into(),
        },
        Scripted::Ok("yes".into()),
    );
    backend.script(&work, Scripted::Ok("yes".to_owned()));
    let mut set = PluginSet::new(Backend::new(Arc::new(backend)), super::super::tests::host());
    let id = PluginId::parse("@acme/recycling").expect("id");
    set.load(PluginSpec {
        id: id.clone(),
        version: "1.0.0".to_owned(),
        wasm: b"\0asm\x01\0\0\0".to_vec(),
        grants: CapabilitySet::new(),
        policy,
        limit: 1,
        quota: Quota::default(),
    })
    .expect("load");
    (set, id, work)
}

fn invoke(set: &mut PluginSet, id: &PluginId, work: &Work, now: u64) {
    let outcome = set
        .call(id, work, CallBudget::from_quota(&Quota::default()), now)
        .expect("invoke");
    assert!(matches!(outcome, CallOutcome::Ok(ref value) if value == "yes"));
}

#[test]
fn shared_execution_releases_the_registry_but_keeps_its_own_instance_serial() {
    use std::sync::mpsc::sync_channel;
    use std::time::Duration;
    let (mut set, first, work) = fixture(InstancePolicy::Stateful);
    let other = PluginId::parse("@acme/other").unwrap();
    set.load(PluginSpec {
        id: other.clone(),
        version: "1.0.0".into(),
        wasm: b"\0asm\x01\0\0\0".to_vec(),
        grants: CapabilitySet::new(),
        policy: InstancePolicy::Stateful,
        limit: 1,
        quota: Quota::default(),
    })
    .unwrap();
    let (entered, ready) = sync_channel(1);
    let (release, wait) = sync_channel(1);
    let wait = Mutex::new(wait);
    let timeout = Duration::from_secs(2);
    let set = set.with_change_sink(Arc::new(move |_, _| {
        entered.send(()).unwrap();
        wait.lock().recv_timeout(timeout).unwrap();
    }));
    let shared = set.into_shared().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let guard = PluginSet::ready(&shared, &first);
            let _ = PluginSet::call_shared(
                guard,
                &first,
                &Work::Event {
                    event_json: "{}".into(),
                },
                CallBudget::from_quota(&Quota::default()),
                1,
                None,
            );
        });
        ready.recv_timeout(timeout).unwrap();
        let outcome = {
            let guard = shared.try_lock().expect("registry must be available");
            assert!(guard.loaded.get(&first).unwrap().guest.try_lock().is_none());
            PluginSet::call_shared(
                guard,
                &other,
                &work,
                CallBudget::from_quota(&Quota::default()),
                1,
                None,
            )
            .unwrap()
        };
        assert!(matches!(outcome, CallOutcome::Ok(_)));
        release.send(()).unwrap();
    });
}

fn instances(set: &PluginSet, id: &PluginId) -> usize {
    set.loaded
        .get(id)
        .expect("still loaded")
        .guest
        .lock()
        .live
        .len()
}

#[test]
fn stateless_recycling_releases_the_guest_as_well_as_its_pool_slot() {
    let (mut set, id, work) = fixture(InstancePolicy::Stateless);
    assert_eq!(instances(&set, &id), 0, "no instance until the first call");
    for now in 1..=2 * RECYCLE_AFTER_CALLS {
        invoke(&mut set, &id, &work, now);
    }
    assert_eq!(instances(&set, &id), 0, "retired guests must be dropped");
    invoke(&mut set, &id, &work, 2 * RECYCLE_AFTER_CALLS + 1);
    assert_eq!(instances(&set, &id), 1);
}

#[test]
fn idle_reclamation_keeps_compiled_code_and_recreates_the_guest_on_demand() {
    let (mut set, id, work) = fixture(InstancePolicy::Stateless);
    let idle = u64::try_from(synra_plugin_host::IDLE_EVICT_AFTER.as_millis()).expect("threshold");
    invoke(&mut set, &id, &work, 1);
    assert_eq!(set.evict_idle_stateless(idle), 0);
    invoke(&mut set, &id, &work, idle);
    assert_eq!(set.evict_idle_stateless(idle + 1), 0, "recently used");
    assert_eq!(set.evict_idle_stateless(idle * 2), 1);
    assert_eq!(instances(&set, &id), 0);
    assert_eq!(set.evict_idle_stateless(idle * 2 + 1), 0);
    invoke(&mut set, &id, &work, idle * 2 + 2);
    assert_eq!(instances(&set, &id), 1);
}

#[test]
fn an_idle_stateful_session_keeps_its_original_guest() {
    let (mut set, id, work) = fixture(InstancePolicy::Stateful);
    invoke(&mut set, &id, &work, 1);
    assert_eq!(set.evict_idle_stateless(1_000_000), 0);
    invoke(&mut set, &id, &work, 1_000_001);
    let loaded = set.loaded.get(&id).expect("plugin").guest.lock();
    assert_eq!(loaded.live.len(), 1);
    let memory = loaded.live.values().next().expect("guest").memory_bytes();
    drop(loaded);
    assert_eq!(memory, 8192, "both calls used the same guest");
}

/// Compare fresh, reused and recreated Wasmtime guests, excluding engine construction.
/// Simulated timestamps drive the idle threshold. Durations use the monotonic clock.
#[test]
#[ignore = "manual timing sample on an idle machine"]
fn profile_guest_reuse_and_idle_recovery() {
    use std::time::Instant;
    use synra_plugin_host::{BackendKind, engine::WasmtimeBackend};

    let engine = WasmtimeBackend::new(BackendKind::WasmtimeCranelift).expect("engine");
    let mut set = PluginSet::new(Backend::new(Arc::new(engine)), super::super::tests::host());
    let id = PluginId::parse("@acme/probe").expect("id");
    let spec = PluginSpec {
        id: id.clone(),
        version: "1.0.0".to_owned(),
        wasm: synra_testkit::component::deactivation_component(false).expect("component"),
        grants: CapabilitySet::new(),
        policy: InstancePolicy::Stateless,
        limit: 1,
        quota: Quota::default(),
    };
    let start = Instant::now();
    set.load(spec).expect("compile");
    println!("load with compilation: {} us", start.elapsed().as_micros());
    assert_eq!(instances(&set, &id), 0);
    let idle = u64::try_from(synra_plugin_host::IDLE_EVICT_AFTER.as_millis()).expect("threshold");
    let timed = |set: &mut PluginSet, at| {
        let budget = CallBudget::from_quota(&Quota::default());
        let start = Instant::now();
        let result = set
            .call(&id, &Work::Deactivate, budget, at)
            .expect("dispatch");
        let elapsed = start.elapsed().as_nanos();
        assert!(result.is_ok(), "guest failed: {result:?}");
        elapsed
    };
    println!("first dispatch: {} ns", timed(&mut set, 0));
    let mut samples = Vec::new();
    for index in 0..100 {
        let now = index * (idle + 2) + 1;
        let reused = timed(&mut set, now);
        let start = Instant::now();
        assert_eq!(set.evict_idle_stateless(now + idle), 1);
        let evict = start.elapsed().as_nanos();
        assert_eq!(instances(&set, &id), 0);
        let restored = timed(&mut set, now + idle + 1);
        samples.push([reused, evict, restored]);
    }
    for (index, label) in ["reused", "evicted", "recreated"].iter().enumerate() {
        samples.sort_unstable_by_key(|row| row[index]);
        let quantiles = [49, 94, 98].map(|rank| samples[rank][index]);
        println!("{label} n=100 ns p50/p95/p99={quantiles:?}");
    }
}
