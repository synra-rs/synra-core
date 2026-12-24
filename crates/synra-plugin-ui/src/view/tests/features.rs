use super::{Component, InvalidView, button, column, node, tree};
use synra_plugin_api::manifest::{ViewComponents, ViewFeature};

#[test]
fn every_extended_control_requires_its_own_declaration() {
    let target = "00000000-0000-4000-8000-000000000001".parse().unwrap();
    let binding = || "submit".into();
    let baseline = ViewComponents::default();
    let names = ["submit".to_owned()];
    let basic = tree(vec![column(1, &[2]), button(2, "submit", true)]);
    basic.validate_for(&names, baseline).unwrap();

    for (feature, component) in [
        (
            ViewFeature::Grid,
            Component::Grid {
                columns: 2,
                children: Box::new([2]),
            },
        ),
        (
            ViewFeature::EditText,
            Component::EditText {
                label: "Draft".into(),
                binding: binding(),
                max_bytes: 64,
            },
        ),
        (
            ViewFeature::RequestFile,
            Component::RequestFile {
                target,
                binding: binding(),
                label: "Get selected file".into(),
            },
        ),
        (
            ViewFeature::SelectFile,
            Component::SelectFile {
                target,
                binding: binding(),
            },
        ),
        (
            ViewFeature::GestureSurface,
            Component::GestureSurface { target, limit: 2 },
        ),
    ] {
        let mut nodes = vec![node(1, component)];
        if feature == ViewFeature::Grid {
            nodes.push(button(2, "submit", true));
        }
        let frame = tree(nodes);
        assert_eq!(
            frame.clone().validate_for(&names, baseline).unwrap_err(),
            InvalidView::Undeclared(feature)
        );
        let declared = ViewComponents::try_from(vec![feature]).unwrap();
        frame.clone().validate_for(&names, declared).unwrap();
        if feature != ViewFeature::GestureSurface {
            assert_eq!(
                frame.validate_for(&[], declared).unwrap_err(),
                InvalidView::Binding
            );
        }
    }
}
