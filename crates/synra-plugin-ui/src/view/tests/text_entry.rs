use super::*;
use synra_plugin_api::view::{MAX_EDITORS, ViewInput, valid_submission};

fn tree(count: usize, label: &str, max_bytes: u32) -> Tree {
    let mut nodes: Vec<_> = (1..=count as u32)
        .map(|id| {
            node(
                id,
                Component::EditText {
                    label: label.into(),
                    binding: "send".into(),
                    max_bytes,
                },
            )
        })
        .collect();
    nodes.push(column(0, &(1..=count as u32).collect::<Vec<_>>()));
    Tree { root: 0, nodes }
}

#[test]
fn editors_are_bounded_and_only_use_declared_bindings() {
    let valid = |count, label: &str, limit| tree(count, label, limit).validate(&["send"]);
    let view = valid(MAX_EDITORS, "提交", 4096).unwrap();
    assert_eq!(view.editors().count(), MAX_EDITORS);
    assert_eq!(view.activation(1), Some("send"));
    assert_eq!(
        valid(MAX_EDITORS + 1, "提交", 1),
        Err(InvalidView::EditorBudget)
    );
    for limit in [0, 4097, u32::MAX] {
        assert_eq!(valid(1, "提交", limit), Err(InvalidView::EditorBudget));
    }
    assert_eq!(valid(1, "\n", 32), Err(InvalidView::InvalidLabel));
    assert_eq!(tree(1, "提交", 32).validate(&[]), Err(InvalidView::Binding));
}

#[test]
fn submissions_are_single_line_utf8_and_do_not_leak_into_debug_output() {
    assert!(valid_submission("你🙂", 7));
    assert!(!valid_submission("你🙂", 6));
    assert!(valid_submission(&"x".repeat(4096), 4096));
    for bad in ["", "  ", "a\nb", "a\rb", "a\u{2028}b", "a\0b"] {
        assert!(!valid_submission(bad, 4096));
    }
    let secret = ViewInput::Submitted("sensitive".into());
    assert!(!format!("{secret:?}").contains("sensitive"));
}
