use super::{CallBudget, CallOutcome, Stub, Work};
use crate::engine::types::PluginInstance;
use synra_plugin_api::view::{Component, ViewCall, ViewEffect, ViewInput};

#[test]
fn view_faults_obey_the_same_limits_as_actions() {
    use super::{Arc, Backend, BackendKind, WasmBackend, WasmtimeBackend};
    use std::time::Duration;

    let backend = Arc::new(WasmtimeBackend::new(BackendKind::WasmtimeCranelift).unwrap());
    let compiled = backend
        .compile(&super::component_bytes(), "@acme/rust-guest")
        .unwrap();
    let read = |id, fuel, millis| {
        let mut guest = Backend::new(backend.clone())
            .instantiate(compiled.as_ref())
            .unwrap();
        let budget = CallBudget {
            fuel: Some(fuel),
            timeout: Some(Duration::from_millis(millis)),
            max_memory_growth: None,
        };
        guest.call(&Work::View(ViewCall::Read(id)), budget).unwrap()
    };
    assert!(matches!(
        read(14, 1000, 1000),
        CallOutcome::FuelExhausted { .. }
    ));
    assert!(matches!(
        read(14, 1_000_000_000, 50),
        CallOutcome::Timeout { .. }
    ));
    assert!(matches!(
        read(15, 1_000_000, 1000),
        CallOutcome::Trap { .. }
    ));
}

pub(super) fn exercise(instance: &mut dyn PluginInstance, host: &Stub) {
    let mut run = |call| {
        instance
            .call(
                &Work::View(call),
                CallBudget::from_quota(&crate::Quota::default()),
            )
            .unwrap()
    };
    let opened = run(ViewCall::Open {
        id: 1,
        entry: "counter".into(),
        language: "zh-CN".into(),
        dark: true,
    });
    check_counter(opened, 0);
    assert_eq!(host.called(), ["platform", "platform"]);
    for request in [41, 42] {
        let outcome = run(ViewCall::Interact {
            id: 1,
            node: 3,
            binding: "increment".into(),
            request,
            input: ViewInput::Press,
        });
        if request == 41 {
            assert!(matches!(outcome, CallOutcome::Failed { code, .. } if code == "viewRejected"));
        } else {
            assert_eq!(outcome, CallOutcome::Effect(ViewEffect::Refresh));
        }
    }
    check_counter(run(ViewCall::Read(1)), 1);
    sync_effects(&mut run);
    for (id, reason) in [
        (2, "node count"),
        (3, "text limit"),
        (4, "utf-8"),
        (5, "binding limit"),
        (6, "edge limit"),
        (7, "text limit"),
        (8, "text limit"),
        (10, "edge limit"),
        (11, "target size"),
    ] {
        let outcome = run(ViewCall::Read(id));
        assert!(
            matches!(&outcome, CallOutcome::Trap { detail } if detail.contains(reason)),
            "{id}: {outcome:?}"
        );
        // Even a refusal must complete post-return before this same instance can run again.
        check_counter(run(ViewCall::Read(1)), 1);
    }
    assert!(matches!(run(ViewCall::Read(9)), CallOutcome::View { .. }));
    assert!(matches!(run(ViewCall::Read(12)), CallOutcome::Trap { .. }));
    let CallOutcome::View { nodes, .. } = run(ViewCall::Read(13)) else {
        panic!("missing file control")
    };
    assert!(
        matches!(&nodes[0].component, Component::SelectFile { target, binding }
        if target.to_string() == "00000000-0000-4000-8000-000000000001" && &**binding == "send")
    );
    submissions(&mut run);
    gesture_surface(&mut run);
    grid_and_schedule(&mut run);
    assert!(run(ViewCall::Close(1)).is_ok());
    assert!(
        matches!(run(ViewCall::Read(1)), CallOutcome::Failed { code, .. } if code == "staleView")
    );
    assert_eq!(host.called(), ["platform", "platform", "platform"]);
}

fn grid_and_schedule(run: &mut impl FnMut(ViewCall) -> CallOutcome) {
    let CallOutcome::View { nodes, .. } = run(ViewCall::Read(20)) else {
        panic!("grid")
    };
    assert_eq!(
        nodes[0].component,
        Component::Grid {
            columns: 3,
            children: Box::new([1])
        }
    );
    for id in [21, 22] {
        assert!(matches!(run(ViewCall::Read(id)), CallOutcome::Trap { .. }));
    }
    let mut schedule = |request| {
        run(ViewCall::Interact {
            id: 1,
            node: 1,
            binding: "schedule".into(),
            request,
            input: ViewInput::Press,
        })
    };
    assert_eq!(
        schedule(16),
        CallOutcome::Effect(ViewEffect::RefreshSchedule((0..16).collect()))
    );
    assert!(matches!(schedule(17), CallOutcome::Trap { .. }));
}

fn submissions(run: &mut impl FnMut(ViewCall) -> CallOutcome) {
    let CallOutcome::View { nodes, .. } = run(ViewCall::Read(16)) else {
        panic!("missing native input")
    };
    assert!(
        matches!(&nodes[0].component, Component::EditText { label, binding, max_bytes: 80 }
        if &**label == "内容" && &**binding == "submit")
    );
    for id in [17, 18, 19] {
        assert!(matches!(run(ViewCall::Read(id)), CallOutcome::Trap { .. }));
    }
    let mut submit = |input| {
        run(ViewCall::Interact {
            id: 1,
            node: 0,
            binding: "submit".into(),
            request: 43,
            input,
        })
    };
    for input in [
        ViewInput::Press,
        ViewInput::Submitted(" ".into()),
        ViewInput::Submitted("a".repeat(4097)),
    ] {
        assert!(matches!(submit(input), CallOutcome::Failed { .. }));
    }
    assert_eq!(
        submit(ViewInput::Submitted("输入🙂".into())),
        CallOutcome::Effect(ViewEffect::Refresh)
    );
}

fn sync_effects(run: &mut impl FnMut(ViewCall) -> CallOutcome) {
    let start = crate::host_calls::monotonic_ms();
    let effect = run(ViewCall::Interact {
        id: 1,
        node: 3,
        binding: "wait".into(),
        request: 44,
        input: ViewInput::Press,
    });
    let CallOutcome::Effect(ViewEffect::RefreshAt(at)) = effect else {
        panic!("missing refresh deadline: {effect:?}");
    };
    assert!((start + 5000..=crate::host_calls::monotonic_ms() + 5000).contains(&at));

    for request in 1..=3 {
        let effect = run(ViewCall::Interact {
            id: 1,
            node: 3,
            binding: "sync".into(),
            request,
            input: ViewInput::Press,
        });
        if request < 3 {
            assert!(matches!(effect, CallOutcome::Trap { .. }));
        } else {
            assert_eq!(
                effect,
                CallOutcome::Effect(ViewEffect::RequestSync(
                    "00000000-0000-4000-8000-000000000007".parse().unwrap()
                ))
            );
        }
    }
}

fn check_counter(outcome: CallOutcome, count: u32) {
    let CallOutcome::View { root: 0, nodes } = outcome else {
        panic!("unexpected {outcome:?}")
    };
    assert_eq!(nodes.len(), 4);
    assert_eq!(nodes[0].component, Component::Column(Box::new([1, 2, 3])));
    assert_eq!(nodes[1].component, Component::Text("计数器".into()));
    assert_eq!(
        nodes[2].component,
        Component::Status(format!("已点击 {count} 次").into())
    );
    assert_eq!(nodes[3].id, 3);
    assert_eq!(
        nodes[3].component,
        Component::Button {
            label: "加一".into(),
            binding: "increment".into(),
            enabled: true,
        }
    );
}

fn gesture_surface(run: &mut impl FnMut(ViewCall) -> CallOutcome) {
    let CallOutcome::View { nodes, .. } = run(ViewCall::Read(23)) else {
        panic!("missing gesture control")
    };
    assert!(
        matches!(&nodes[0].component, Component::GestureSurface { target, limit: 2 }
        if target.to_string() == "00000000-0000-4000-8000-000000000003")
    );
    for id in [24, 25] {
        assert!(matches!(run(ViewCall::Read(id)), CallOutcome::Trap { .. }));
    }
}
