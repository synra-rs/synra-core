mod features;
mod gestures;
mod grid;
mod limits;
mod navigation;
mod text_entry;

use super::{Component, InvalidView, Node, Tree};

fn node(id: u32, component: Component) -> Node {
    Node { id, component }
}

fn text(id: u32, body: &str) -> Node {
    node(id, Component::Text(body.into()))
}

fn column(id: u32, children: &[u32]) -> Node {
    node(id, Component::Column(children.into()))
}

fn button(id: u32, binding: &str, enabled: bool) -> Node {
    node(
        id,
        Component::Button {
            label: "继续".into(),
            enabled,
            binding: binding.into(),
        },
    )
}

fn tree(nodes: Vec<Node>) -> Tree {
    Tree { root: 1, nodes }
}

#[test]
fn record_order_does_not_select_the_root_or_move_siblings() {
    let group = column(1, &[5, 4, 3]);
    let view = tree(vec![
        text(3, "说明"),
        button(4, "next", false),
        group.clone(),
        column(5, &[u32::MAX]),
        button(u32::MAX, "next", true),
    ])
    .validate(&["next"])
    .unwrap();
    assert_eq!(view.component(view.root()), Some(&group.component));
    assert_eq!(view.activation(u32::MAX), Some("next"));
    for id in [1, 3, 4, 5, 42] {
        assert_eq!(view.activation(id), None);
    }
}

#[test]
fn disabled_buttons_also_require_a_declared_local_event() {
    for enabled in [false, true] {
        let draft = tree(vec![button(1, "undeclared", enabled)]);
        assert_eq!(draft.validate(&["next"]), Err(InvalidView::Binding));
        for name in ["", "*", "device:send", "open/window", &"a".repeat(65)] {
            let draft = tree(vec![button(1, name, enabled)]);
            assert_eq!(draft.validate(&[name]), Err(InvalidView::Binding));
        }
    }
}

#[test]
fn rejects_missing_roots_dangling_children_and_ambiguous_ids() {
    let cases = [
        (vec![], InvalidView::Size),
        (vec![column(1, &[])], InvalidView::Children),
        (vec![text(2, "x")], InvalidView::MissingNode),
        (vec![column(1, &[2])], InvalidView::MissingNode),
        (vec![text(1, "x"), text(1, "y")], InvalidView::DuplicateId),
    ];
    for (nodes, error) in cases {
        assert_eq!(tree(nodes).validate(&[]), Err(error));
    }
}

#[test]
fn disallows_cycles_duplicate_edges_shared_children_and_disconnected_graphs() {
    let cases = [
        vec![column(1, &[1])],
        vec![column(1, &[2]), column(2, &[1])],
        vec![column(1, &[2, 2]), text(2, "x")],
        vec![column(1, &[2, 3]), column(2, &[3]), text(3, "x")],
        vec![text(1, "x"), text(2, "y")],
        vec![text(1, "x"), column(2, &[3]), column(3, &[2])],
    ];
    for nodes in cases {
        assert_eq!(tree(nodes).validate(&[]), Err(InvalidView::Graph));
    }
}

#[test]
fn rejects_blank_control_and_bidi_text_on_every_visible_surface() {
    for label in [
        "",
        "  ",
        "a\n",
        "a\u{061c}",
        "a\u{202e}",
        "a\u{2066}",
        "a\u{200f}",
    ] {
        for component in [
            Component::Text(label.into()),
            Component::Status(label.into()),
            Component::Button {
                label: label.into(),
                enabled: true,
                binding: "next".into(),
            },
        ] {
            assert_eq!(
                tree(vec![node(1, component)]).validate(&["next"]),
                Err(InvalidView::InvalidLabel)
            );
        }
    }
}
