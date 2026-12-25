//! Lift only declared layout roles and bounded child lists.
use super::{
    Button, Component, ComponentType, Lift, MAX_LABEL_BYTES, Store, StoreData, WasmList, binding,
    children, label,
};
use synra_plugin_api::view::GroupRole;

#[derive(ComponentType, Lift, Clone, Copy)]
#[component(enum)]
#[repr(u8)]
enum Role {
    #[component(name = "section")]
    Section,
    #[component(name = "item-list")]
    ItemList,
    #[component(name = "menu")]
    Menu,
    #[component(name = "action-row")]
    ActionRow,
    #[component(name = "device")]
    Device,
    #[component(name = "copy")]
    Copy,
    #[component(name = "paste")]
    Paste,
    #[component(name = "upload")]
    Upload,
    #[component(name = "download")]
    Download,
}

#[derive(ComponentType, Lift)]
#[component(record)]
pub(super) struct Group {
    role: Role,
    children: WasmList<u32>,
}

impl Group {
    pub(super) fn copy(
        &self,
        store: &Store<StoreData>,
        edges: &mut usize,
    ) -> anyhow::Result<Component> {
        let role = match self.role {
            Role::Section => GroupRole::Section,
            Role::ItemList => GroupRole::ItemList,
            Role::Menu => GroupRole::Menu,
            Role::ActionRow => GroupRole::ActionRow,
            Role::Device => GroupRole::Device,
            Role::Copy => GroupRole::Copy,
            Role::Paste => GroupRole::Paste,
            Role::Upload => GroupRole::Upload,
            Role::Download => GroupRole::Download,
        };
        Ok(Component::Group {
            role,
            children: children(&self.children, store, edges)?,
        })
    }
}

impl Button {
    pub(super) fn navigation(
        &self,
        back: bool,
        store: &Store<StoreData>,
        left: &mut usize,
    ) -> anyhow::Result<Component> {
        Ok(Component::Navigation {
            back,
            label: label(&self.label, store, MAX_LABEL_BYTES, left)?.into(),
            enabled: self.enabled,
            binding: binding(&self.binding, store)?,
        })
    }
}
