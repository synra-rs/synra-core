//! Budget all guest-owned children and labels before copying any list.
use super::{CallOutcome, ComponentType, Lift, Store, StoreData, WasmList};
mod layout;
use synra_plugin_api::manifest::MAX_NAME_LEN;
use synra_plugin_api::view::{
    Component, MAX_CHILDREN, MAX_LABEL_BYTES, MAX_NODES, MAX_PARAGRAPH_BYTES, MAX_SUBMISSION_BYTES,
    MAX_TEXT_BYTES, Node,
};

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct GuestTree {
    root: u32,
    nodes: WasmList<GuestNode>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct GuestNode {
    id: u32,
    control: Control,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
pub(super) enum Control {
    #[component(name = "column")]
    Column(WasmList<u32>),
    #[component(name = "text")]
    Text(WasmList<u8>),
    #[component(name = "status")]
    Status(WasmList<u8>),
    #[component(name = "button")]
    Button(Button),
    #[component(name = "select-file")]
    SelectFile(FileButton),
    #[component(name = "edit-text")]
    EditText(TextEntry),
    #[component(name = "grid")]
    Grid(ButtonGrid),
    #[component(name = "gesture-surface")]
    GestureSurface(GestureArea),
    #[component(name = "request-file")]
    RequestFile(FileRequest),
    #[component(name = "group")]
    Group(layout::Group),
    #[component(name = "progress")]
    Progress(u8),
    #[component(name = "feedback")]
    Feedback(WasmList<u8>),
    #[component(name = "header-action")]
    HeaderAction(Button),
    #[component(name = "back")]
    Back(Button),
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct GestureArea {
    target: WasmList<u8>,
    limit: u8,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct TextEntry {
    label: WasmList<u8>,
    binding: WasmList<u8>,
    #[component(name = "max-bytes")]
    max_bytes: u32,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct FileRequest {
    label: WasmList<u8>,
    target: WasmList<u8>,
    binding: WasmList<u8>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct FileButton {
    target: WasmList<u8>,
    binding: WasmList<u8>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct Button {
    label: WasmList<u8>,
    enabled: bool,
    binding: WasmList<u8>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct ButtonGrid {
    columns: u8,
    children: WasmList<u32>,
}

fn children(
    ids: &WasmList<u32>,
    store: &Store<StoreData>,
    left: &mut usize,
) -> anyhow::Result<Box<[u32]>> {
    anyhow::ensure!(
        ids.len() <= MAX_CHILDREN && ids.len() <= *left,
        "view edge limit"
    );
    *left -= ids.len();
    Ok(ids
        .as_le_slice(store)
        .iter()
        .copied()
        .map(u32::from_le)
        .collect())
}

impl GuestTree {
    pub(super) fn copy_bounded(&self, store: &mut Store<StoreData>) -> anyhow::Result<CallOutcome> {
        let count = self.nodes.len();
        anyhow::ensure!((1..=MAX_NODES).contains(&count), "invalid view node count");
        let mut nodes = Vec::with_capacity(count);
        let mut text_left = MAX_TEXT_BYTES;
        // A valid tree has exactly n-1 edges. Limit all containers together before copying.
        let mut edges_left = count - 1;
        for index in 0..count {
            let node = self
                .nodes
                .get(&mut *store, index)
                .ok_or_else(|| anyhow::anyhow!("missing view node"))??;
            let component = match node.control {
                Control::Column(ids) => Component::Column(children(&ids, store, &mut edges_left)?),
                Control::Grid(grid) => {
                    anyhow::ensure!(
                        synra_plugin_api::view::GRID_COLUMNS.contains(&grid.columns),
                        "invalid grid width"
                    );
                    Component::Grid {
                        columns: grid.columns,
                        children: children(&grid.children, store, &mut edges_left)?,
                    }
                }
                Control::Group(group) => group.copy(store, &mut edges_left)?,
                Control::Progress(value) => Component::Progress(value),
                Control::Feedback(bytes) => Component::Feedback(
                    label(&bytes, store, MAX_LABEL_BYTES, &mut text_left)?.into(),
                ),
                Control::HeaderAction(button) => button.navigation(false, store, &mut text_left)?,
                Control::Back(button) => button.navigation(true, store, &mut text_left)?,
                Control::Text(bytes) => Component::Text(
                    label(&bytes, store, MAX_PARAGRAPH_BYTES, &mut text_left)?.into(),
                ),
                Control::Status(bytes) => {
                    Component::Status(label(&bytes, store, MAX_LABEL_BYTES, &mut text_left)?.into())
                }
                Control::RequestFile(button) => Component::RequestFile {
                    target: target(&button.target, store)?,
                    label: label(&button.label, store, MAX_LABEL_BYTES, &mut text_left)?.into(),
                    binding: binding(&button.binding, store)?,
                },
                Control::SelectFile(button) => Component::SelectFile {
                    target: target(&button.target, store)?,
                    binding: binding(&button.binding, store)?,
                },
                Control::GestureSurface(area) => Component::GestureSurface {
                    target: target(&area.target, store)?,
                    limit: area.limit,
                },
                Control::EditText(field) => {
                    anyhow::ensure!(
                        (1..=MAX_SUBMISSION_BYTES).contains(&field.max_bytes),
                        "view input limit"
                    );
                    Component::EditText {
                        label: label(&field.label, store, MAX_LABEL_BYTES, &mut text_left)?.into(),
                        binding: binding(&field.binding, store)?,
                        max_bytes: field.max_bytes,
                    }
                }
                Control::Button(button) => Component::Button {
                    label: label(&button.label, store, MAX_LABEL_BYTES, &mut text_left)?.into(),
                    enabled: button.enabled,
                    binding: binding(&button.binding, store)?,
                },
            };
            nodes.push(Node {
                id: node.id,
                component,
            });
        }
        Ok(CallOutcome::View {
            root: self.root,
            nodes,
        })
    }
}

fn target(
    bytes: &WasmList<u8>,
    store: &Store<StoreData>,
) -> anyhow::Result<synra_protocol::DeviceId> {
    anyhow::ensure!(bytes.len() == 36, "invalid view target size");
    let raw = std::str::from_utf8(bytes.as_le_slice(store))?;
    let target = raw.parse::<synra_protocol::DeviceId>()?;
    anyhow::ensure!(target.to_string() == raw, "invalid view target");
    Ok(target)
}

fn binding(bytes: &WasmList<u8>, store: &Store<StoreData>) -> anyhow::Result<Box<str>> {
    anyhow::ensure!(bytes.len() <= MAX_NAME_LEN, "view binding limit");
    Ok(std::str::from_utf8(bytes.as_le_slice(store))?.into())
}

fn label<'a>(
    bytes: &WasmList<u8>,
    store: &'a Store<StoreData>,
    limit: usize,
    remaining: &mut usize,
) -> anyhow::Result<&'a str> {
    anyhow::ensure!(
        bytes.len() <= limit && bytes.len() <= *remaining,
        "view text limit"
    );
    *remaining -= bytes.len();
    Ok(std::str::from_utf8(bytes.as_le_slice(store))?)
}
