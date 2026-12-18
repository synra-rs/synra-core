use super::{Component, InvalidView, Node, Tree, column, node};

fn area(id: u32, limit: u8) -> Node {
    node(
        id,
        Component::GestureSurface {
            target: "00000000-0000-4000-8000-000000000001".parse().unwrap(),
            limit,
        },
    )
}

#[test]
fn a_surface_is_unique_bounded_and_never_a_button() {
    for limit in [1, 2] {
        let view = Tree {
            root: 3,
            nodes: vec![area(3, limit)],
        }
        .validate(&[])
        .unwrap();
        assert_eq!(view.activation(3), None);
    }
    for nodes in [
        vec![area(0, 0)],
        vec![area(0, 3)],
        vec![column(0, &[1, 2]), area(1, 1), area(2, 2)],
    ] {
        assert_eq!(
            Tree { root: 0, nodes }.validate(&[]).unwrap_err(),
            InvalidView::GestureSurface
        );
    }
}
