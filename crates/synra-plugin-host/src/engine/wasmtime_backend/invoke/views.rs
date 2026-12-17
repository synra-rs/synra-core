//! Decode guest-owned lists before post-return. Generated owned bindings would copy
//! repeated references before the host could inspect their lengths.
use super::super::StoreData;
use super::super::bindings::synra::plugin::types::{
    Interaction, ViewContext, ViewError, ViewInput as Payload,
};
use super::{CallFailure, CallOutcome, EngineInstance};
use synra_plugin_api::manifest::MAX_NAME_LEN;
use synra_plugin_api::view::{
    Component, MAX_CHILDREN, MAX_LABEL_BYTES, MAX_NODES, MAX_PARAGRAPH_BYTES, MAX_SUBMISSION_BYTES,
    MAX_TEXT_BYTES, Node, ViewCall, ViewEffect, ViewInput, valid_submission,
};
use wasmtime::Store;
use wasmtime::component::{ComponentNamedList, ComponentType, Func, Lift, Lower, WasmList};

#[derive(ComponentType, Lift)]
#[component(variant)]
enum GuestEffect {
    #[component(name = "unchanged")]
    Unchanged,
    #[component(name = "refresh")]
    Refresh,
    #[component(name = "request-sync")]
    RequestSync(WasmList<u8>),
    #[component(name = "refresh-at")]
    RefreshAt(u64),
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct GuestTree {
    root: u32,
    nodes: WasmList<GuestNode>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct GuestNode {
    id: u32,
    control: Control,
}

#[derive(ComponentType, Lift)]
#[component(variant)]
enum Control {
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
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct TextEntry {
    label: WasmList<u8>,
    binding: WasmList<u8>,
    #[component(name = "max-bytes")]
    max_bytes: u32,
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct FileButton {
    target: WasmList<u8>,
    binding: WasmList<u8>,
}

#[derive(ComponentType, Lift)]
#[component(record)]
struct Button {
    label: WasmList<u8>,
    enabled: bool,
    binding: WasmList<u8>,
}

impl EngineInstance {
    pub(super) fn invoke_view(
        &mut self,
        export: Func,
        call: &ViewCall,
    ) -> Result<CallOutcome, CallFailure> {
        match call {
            ViewCall::Open {
                id,
                entry,
                language,
                dark,
            } => {
                let context = ViewContext {
                    id: *id,
                    entry: entry.clone(),
                    language: language.clone(),
                    dark: *dark,
                };
                self.bounded(export, (context,), GuestTree::copy_bounded)
            }
            ViewCall::Read(id) => self.bounded(export, (*id,), GuestTree::copy_bounded),
            ViewCall::Close(id) => {
                self.invoke::<_, ()>(export, (*id,))?;
                Ok(CallOutcome::Ok(String::new()))
            }
            ViewCall::Interact {
                id,
                node,
                binding,
                request,
                input,
            } => {
                let input = match input {
                    ViewInput::Press => Payload::Press,
                    ViewInput::Attachment(id) => Payload::Attachment(id.to_string()),
                    ViewInput::Submitted(text) if valid_submission(text, MAX_SUBMISSION_BYTES) => {
                        Payload::Submitted(text.clone())
                    }
                    ViewInput::Submitted(_) => return Ok(refusal(ViewError::Rejected)),
                };
                let interaction = Interaction {
                    id: *id,
                    node: *node,
                    binding: binding.clone(),
                    request: *request,
                    input,
                };
                self.bounded(export, (interaction,), GuestEffect::copy_bounded)
            }
        }
    }

    fn bounded<P: ComponentNamedList + Lower, R: ComponentType + Lift>(
        &mut self,
        export: Func,
        params: P,
        copy: fn(&R, &mut Store<StoreData>) -> anyhow::Result<CallOutcome>,
    ) -> Result<CallOutcome, CallFailure> {
        let func = export
            .typed::<P, (Result<R, ViewError>,)>(&self.store)
            .map_err(CallFailure::Trap)?;
        let (answer,) = func
            .call(&mut self.store, params)
            .map_err(CallFailure::Trap)?;
        // A successful call needs post-return even when a nested list fails to lift.
        let result = match answer {
            Ok(value) => copy(&value, &mut self.store),
            Err(error) => Ok(refusal(error)),
        };
        func.post_return(&mut self.store)
            .map_err(CallFailure::Trap)?;
        result.map_err(CallFailure::Trap)
    }
}

impl GuestEffect {
    fn copy_bounded(&self, store: &mut Store<StoreData>) -> anyhow::Result<CallOutcome> {
        Ok(CallOutcome::Effect(match self {
            Self::Refresh => ViewEffect::Refresh,
            Self::RefreshAt(ms) => ViewEffect::RefreshAt(*ms),
            Self::Unchanged => ViewEffect::Unchanged,
            Self::RequestSync(bytes) => {
                anyhow::ensure!(bytes.len() == 36, "invalid sync request size");
                let raw = std::str::from_utf8(bytes.as_le_slice(&*store))?;
                let id = raw.parse::<synra_protocol::RequestId>()?;
                anyhow::ensure!(id.to_string() == raw, "invalid sync request");
                ViewEffect::RequestSync(id)
            }
        }))
    }
}

fn refusal(error: ViewError) -> CallOutcome {
    let code = match error {
        ViewError::Unavailable => "notImplemented",
        ViewError::Stale => "staleView",
        ViewError::Rejected => "viewRejected",
    };
    CallOutcome::Failed {
        code: code.into(),
        message: "guest refused the view call".into(),
        details: None,
    }
}

impl GuestTree {
    fn copy_bounded(&self, store: &mut Store<StoreData>) -> anyhow::Result<CallOutcome> {
        let count = self.nodes.len();
        anyhow::ensure!((1..=MAX_NODES).contains(&count), "invalid view node count");
        let mut nodes = Vec::with_capacity(count);
        let mut text_left = MAX_TEXT_BYTES;
        // A valid tree has exactly n-1 edges. Limit all columns together before copying.
        let mut edges_left = count - 1;
        for index in 0..count {
            let node = self
                .nodes
                .get(&mut *store, index)
                .ok_or_else(|| anyhow::anyhow!("missing view node"))??;
            let component = match node.control {
                Control::Column(ids) => {
                    anyhow::ensure!(
                        ids.len() <= MAX_CHILDREN && ids.len() <= edges_left,
                        "view edge limit"
                    );
                    edges_left -= ids.len();
                    let children = ids
                        .as_le_slice(&*store)
                        .iter()
                        .copied()
                        .map(u32::from_le)
                        .collect();
                    Component::Column(children)
                }
                Control::Text(bytes) => Component::Text(
                    label(&bytes, store, MAX_PARAGRAPH_BYTES, &mut text_left)?.into(),
                ),
                Control::Status(bytes) => {
                    Component::Status(label(&bytes, store, MAX_LABEL_BYTES, &mut text_left)?.into())
                }
                Control::SelectFile(button) => {
                    anyhow::ensure!(button.target.len() == 36, "invalid view target size");
                    let raw = std::str::from_utf8(button.target.as_le_slice(&*store))?;
                    let target = raw.parse::<synra_protocol::DeviceId>()?;
                    anyhow::ensure!(target.to_string() == raw, "invalid view target");
                    Component::SelectFile {
                        target,
                        binding: binding(&button.binding, store)?,
                    }
                }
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
