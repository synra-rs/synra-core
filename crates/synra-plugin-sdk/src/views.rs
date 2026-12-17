pub use crate::exports::synra::plugin::views::Guest;
pub use crate::generated::bindings::synra::plugin::types::{
    Interaction, ViewButton, ViewContext, ViewControl, ViewEffect, ViewError, ViewNode, ViewTree,
};

impl ViewNode {
    /// A vertical group in the specified order.
    pub fn column(id: u32, children: impl Into<Vec<u32>>) -> Self {
        Self {
            id,
            control: ViewControl::Column(children.into()),
        }
    }

    /// A paragraph.
    pub fn text(id: u32, text: impl Into<String>) -> Self {
        Self {
            id,
            control: ViewControl::Text(text.into().into_bytes()),
        }
    }

    /// A short status label.
    pub fn status(id: u32, label: impl Into<String>) -> Self {
        Self {
            id,
            control: ViewControl::Status(label.into().into_bytes()),
        }
    }

    /// A button bound to a local event declared for the entry.
    pub fn button(
        id: u32,
        label: impl Into<String>,
        binding: impl Into<String>,
        enabled: bool,
    ) -> Self {
        Self {
            id,
            control: ViewControl::Button(ViewButton {
                label: label.into().into_bytes(),
                binding: binding.into().into_bytes(),
                enabled,
            }),
        }
    }
}
