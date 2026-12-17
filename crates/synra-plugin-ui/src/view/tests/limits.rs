use super::{Component, Node, column, node, text, tree};
use crate::view::InvalidView;

fn wide(count: u32) -> Vec<Node> {
    let children: Vec<_> = (2..count + 2).collect();
    let mut nodes = vec![column(1, &children)];
    nodes.extend(children.into_iter().map(|id| text(id, "字")));
    nodes
}

#[test]
fn width_and_depth_have_independent_limits() {
    for (width, result) in [(63, Ok(())), (64, Ok(())), (65, Err(InvalidView::Children))] {
        assert_eq!(tree(wide(width)).validate(&[]).map(drop), result);
    }
    for (depth, result) in [
        (23, Ok(())),
        (24, Ok(())),
        (25, Err(InvalidView::Depth)),
        (512, Err(InvalidView::Depth)),
    ] {
        let mut nodes: Vec<_> = (1..depth).map(|id| column(id, &[id + 1])).collect();
        nodes.push(text(depth, "leaf"));
        assert_eq!(tree(nodes).validate(&[]).map(drop), result);
    }
}

#[test]
fn node_limit_counts_the_root_and_intermediate_columns() {
    for (count, result) in [(511, Ok(())), (512, Ok(())), (513, Err(InvalidView::Size))] {
        let mut nodes = vec![column(1, &[2, 3, 4, 5, 6, 7, 8, 9])];
        let leaves: Vec<_> = (10..=count).collect();
        for (id, group) in (2..).zip(leaves.chunks(64)) {
            nodes.push(column(id, group));
        }
        nodes.extend(leaves.into_iter().map(|id| text(id, "x")));
        assert_eq!(tree(nodes).validate(&[]).map(drop), result);
    }
}

#[test]
fn total_counts_utf8_bytes_from_different_kinds_together() {
    for (suffix, result) in [(0, Ok(())), (1, Ok(())), (2, Err(InvalidView::TextBudget))] {
        let mut nodes = vec![column(1, &(2..=19).collect::<Vec<_>>())];
        nodes.extend((2..=16).map(|id| text(id, &"x".repeat(4096))));
        nodes.push(text(17, &"x".repeat(4090)));
        nodes.push(node(18, Component::Status("已".into())));
        nodes.push(node(
            19,
            Component::Button {
                label: "a".repeat(2 + suffix).into(),
                enabled: false,
                binding: "next".into(),
            },
        ));
        assert_eq!(tree(nodes).validate(&["next"]).map(drop), result);
    }
}

#[test]
fn each_kind_enforces_its_own_byte_limit() {
    for delta in [-1, 0, 1] {
        let label = "x".repeat(128usize.checked_add_signed(delta).unwrap());
        let paragraph = "x".repeat(4096usize.checked_add_signed(delta).unwrap());
        let result = if delta > 0 {
            Err(InvalidView::InvalidLabel)
        } else {
            Ok(())
        };
        for component in [
            Component::Text(paragraph.into()),
            Component::Status(label.as_str().into()),
            Component::Button {
                label: label.as_str().into(),
                enabled: true,
                binding: "next".into(),
            },
        ] {
            assert_eq!(
                tree(vec![node(1, component)]).validate(&["next"]).map(drop),
                result
            );
        }
    }
}
