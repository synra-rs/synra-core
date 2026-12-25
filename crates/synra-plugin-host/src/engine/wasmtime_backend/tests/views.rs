//! Values the typed Rust SDK cannot express. All offsets refer to an isolated
//! wasm32 test module encoded from the production WIT world.
use super::{CallBudget, CallOutcome, WasmBackend, Work, backend_and_executor, instantiate};
use crate::engine::wasmtime_backend::bindings::synra::plugin::types::ViewNode;
use synra_plugin_api::view::{Component, MAX_PARAGRAPH_BYTES, MAX_TEXT_BYTES, ViewCall};
use wasmtime::component::ComponentType;

/// A successful result at 0 contains the root at 4 and the nodes list at 8.
/// A single node at 32 holds its control tag at 36, then the text list at 40.
const CONTROL: &str = r"
    (i32.store (i32.const 8) (i32.const 32))
    (i32.store (i32.const 12) (i32.const 1))
    (i32.store8 (i32.const 36) (i32.wrap_i64 (local.get 0)))
    (i32.store (i32.const 40) (i32.const 128))
    (i32.store (i32.const 44) (i32.const 1))
    (i32.store8 (i32.const 128) (i32.const 65))
    (i32.const 0)
";

/// Every node references the same 4096 bytes. Count the text once
/// per node, even when the guest pays for only one copy in its own memory.
const SHARED_TEXT: &str = r"
    (local $node i32)
    (local $count i32)
    (local.set $count (i32.wrap_i64 (local.get 0)))
    (i32.store (i32.const 8) (i32.const 32))
    (i32.store (i32.const 12) (local.get $count))
    (memory.fill (i32.const 4096) (i32.const 65) (i32.const 4096))
    (local.set $node (i32.const 32))
    (loop $fill
        (i32.store (local.get $node) (local.get $count))
        (i32.store8 offset=4 (local.get $node) (i32.const 1))
        (i32.store offset=8 (local.get $node) (i32.const 4096))
        (i32.store offset=12 (local.get $node) (i32.const 4096))
        (local.set $node (i32.add (local.get $node) (i32.const {stride})))
        (local.set $count (i32.sub (local.get $count) (i32.const 1)))
        (br_if $fill (local.get $count)))
    (i32.const 0)
";

fn exercise(body: &str, check: impl FnOnce(&mut dyn FnMut(u64) -> CallOutcome)) {
    let bytes = synra_testkit::component::view_read_component(body).unwrap();
    let (backend, _executor) = backend_and_executor();
    let artifact = backend.compile(&bytes, "@acme/view-limits").unwrap();
    let mut instance = instantiate(&backend, artifact.as_ref());
    check(&mut |id| {
        instance
            .call(
                &Work::View(ViewCall::Read(id)),
                CallBudget::from_quota(&crate::Quota::default()),
            )
            .unwrap()
    });
}

#[test]
fn unknown_controls_never_publish_a_partial_frame_or_poison_the_next_read() {
    exercise(CONTROL, |read| {
        for tag in [14, 255] {
            let bad = read(tag);
            assert!(matches!(bad, CallOutcome::Trap { .. }), "{bad:?}");
            let CallOutcome::View { nodes, .. } = read(1) else {
                panic!("the next read must succeed after post-return")
            };
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].component, Component::Text("A".into()));
        }
    });
}

#[test]
fn aliased_text_is_charged_per_node_before_copying() {
    let body = SHARED_TEXT.replace("{stride}", &ViewNode::SIZE32.to_string());
    exercise(&body, |read| {
        let count = u64::try_from(MAX_TEXT_BYTES / MAX_PARAGRAPH_BYTES).unwrap();
        for size in [count, count + 1, count] {
            let outcome = read(size);
            if size > count {
                assert!(
                    matches!(outcome, CallOutcome::Trap { detail } if detail.contains("text limit"))
                );
            } else {
                let CallOutcome::View { nodes, .. } = outcome else {
                    panic!("exactly the text budget should fit: {outcome:?}");
                };
                assert_eq!(nodes.len(), usize::try_from(size).unwrap());
                assert!(nodes.iter().all(|node| matches!(&node.component,
                    Component::Text(text) if text.len() == MAX_PARAGRAPH_BYTES)));
            }
        }
    });
}
