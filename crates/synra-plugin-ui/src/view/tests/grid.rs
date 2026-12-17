use super::*;

fn grid(columns: u8, children: &[u32]) -> Node {
    node(
        1,
        Component::Grid {
            columns,
            children: children.into(),
        },
    )
}

#[test]
fn partial_rows_preserve_button_order_and_permissions() {
    for width in 2..=5 {
        let group = grid(width, &[3, 2]);
        let view = tree(vec![
            group.clone(),
            button(2, "send", true),
            button(3, "send", false),
        ])
        .validate(&["send"])
        .unwrap();
        assert_eq!(view.component(1), Some(&group.component));
        assert_eq!(view.activation(2), Some("send"));
        assert_eq!(view.activation(3), None);
    }
}

#[test]
fn invalid_grids_cannot_bypass_graph_or_binding_checks() {
    for width in [0, 1, 6, u8::MAX] {
        assert_eq!(
            tree(vec![grid(width, &[2]), button(2, "send", true)]).validate(&["send"]),
            Err(InvalidView::Grid)
        );
    }
    assert_eq!(
        tree(vec![grid(3, &[2]), text(2, "x")]).validate(&[]),
        Err(InvalidView::Grid)
    );
    assert_eq!(
        tree(vec![grid(3, &[2, 2]), button(2, "send", true)]).validate(&["send"]),
        Err(InvalidView::Graph)
    );
    assert!(
        tree(vec![grid(3, &[2]), button(2, "send", true)])
            .validate(&[])
            .is_err()
    );
    assert_eq!(
        tree(vec![grid(3, &[])]).validate(&[]),
        Err(InvalidView::Children)
    );
}
