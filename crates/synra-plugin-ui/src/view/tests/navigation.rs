use super::{Component, InvalidView, Node, column, node, tree};

fn action(id: u32, back: bool) -> Node {
    node(
        id,
        Component::Navigation {
            back,
            label: "Files".into(),
            enabled: true,
            binding: "open".into(),
        },
    )
}

#[test]
fn navigation_is_bound_to_one_root_entry_and_one_declared_action() {
    let controls = tree(vec![column(1, &[2, 3]), action(2, true), action(3, false)]);
    let view = controls.clone().validate(&["open"]).unwrap();
    assert_eq!(view.navigation(true), Some((2, "Files", "open", true)));
    assert_eq!(view.activation(3), Some("open"));
    assert_eq!(controls.validate(&[]), Err(InvalidView::Binding));
    for invalid in [
        vec![action(1, true)],
        vec![column(1, &[2]), column(2, &[3]), action(3, false)],
        vec![column(1, &[2, 3]), action(2, true), action(3, true)],
    ] {
        assert_eq!(
            tree(invalid).validate(&["open"]),
            Err(InvalidView::Navigation)
        );
    }
}

#[test]
fn groups_obey_link_budgets_and_progress_is_bounded() {
    let group = node(
        1,
        Component::Group {
            role: super::super::GroupRole::Section,
            children: Box::new([2]),
        },
    );
    assert_eq!(
        tree(vec![group.clone()]).validate(&[]),
        Err(InvalidView::MissingNode)
    );
    assert!(
        tree(vec![group.clone(), node(2, Component::Progress(100))])
            .validate(&[])
            .is_ok()
    );
    assert!(
        tree(vec![group, node(2, Component::Progress(101))])
            .validate(&[])
            .is_err()
    );
}
