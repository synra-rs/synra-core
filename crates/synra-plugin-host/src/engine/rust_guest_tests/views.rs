use super::{CallBudget, CallOutcome, Stub, Work};
use crate::engine::types::PluginInstance;
use synra_plugin_api::view::{Component, ViewCall, ViewEffect};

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
        });
        if request == 41 {
            assert!(matches!(outcome, CallOutcome::Failed { code, .. } if code == "viewRejected"));
        } else {
            assert_eq!(outcome, CallOutcome::Effect(ViewEffect::Refresh));
        }
    }
    check_counter(run(ViewCall::Read(1)), 1);
    for (id, reason) in [
        (2, "node count"),
        (3, "text limit"),
        (4, "utf-8"),
        (5, "binding limit"),
        (6, "edge limit"),
        (7, "text limit"),
        (8, "text limit"),
        (10, "edge limit"),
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
    assert!(run(ViewCall::Close(1)).is_ok());
    assert!(
        matches!(run(ViewCall::Read(1)), CallOutcome::Failed { code, .. } if code == "staleView")
    );
    assert_eq!(host.called(), ["platform", "platform", "platform"]);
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
