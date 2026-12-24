pub use crate::exports::synra::plugin::views::Guest;
pub use crate::generated::bindings::synra::plugin::types::{
    ButtonGrid, FileButton, FileRequest, GestureArea, Interaction, TextEntry, ViewButton,
    ViewContext, ViewControl, ViewEffect, ViewError, ViewInput, ViewNode, ViewTree,
};

impl ViewEffect {
    /// Ask to review a missing installation. Pass the status request ID returned
    /// by the host. The user still decides whether to send the package.
    pub fn request_sync(ticket: impl Into<String>) -> Self {
        Self::RequestSync(ticket.into().into_bytes())
    }
}

impl ViewNode {
    /// Request one native capture area for one or two contacts. The host checks
    /// the current session and peer before delivering anything to `gestures::Guest`.
    pub fn gesture_surface(id: u32, target: impl Into<String>, limit: u8) -> Self {
        Self {
            id,
            control: ViewControl::GestureSurface(GestureArea {
                target: target.into().into_bytes(),
                limit,
            }),
        }
    }

    /// Button IDs in reading order. Request 2–5 columns, including a partial last row.
    pub fn grid(id: u32, columns: u8, children: impl Into<Vec<u32>>) -> Self {
        Self {
            id,
            control: ViewControl::Grid(ButtonGrid {
                columns,
                children: children.into(),
            }),
        }
    }

    /// Single-line editor with an explicit submit button. The limit is 1–4096 UTF-8 bytes.
    pub fn edit_text(
        id: u32,
        label: impl Into<String>,
        binding: impl Into<String>,
        max_bytes: u32,
    ) -> Self {
        Self {
            id,
            control: ViewControl::EditText(TextEntry {
                label: label.into().into_bytes(),
                binding: binding.into().into_bytes(),
                max_bytes,
            }),
        }
    }

    /// Request one ordinary file from the displayed peer. An activation provides
    /// an opaque job ID. Send one declared device event to this target in the callback.
    pub fn request_file(
        id: u32,
        label: impl Into<String>,
        target: impl Into<String>,
        binding: impl Into<String>,
    ) -> Self {
        Self {
            id,
            control: ViewControl::RequestFile(FileRequest {
                label: label.into().into_bytes(),
                target: target.into().into_bytes(),
                binding: binding.into().into_bytes(),
            }),
        }
    }

    /// Request a trusted single-file picker for one proposed device.
    /// An accepted interaction carries a handle for `host::transfer_send`.
    pub fn select_file(id: u32, target: impl Into<String>, binding: impl Into<String>) -> Self {
        Self {
            id,
            control: ViewControl::SelectFile(FileButton {
                target: target.into().into_bytes(),
                binding: binding.into().into_bytes(),
            }),
        }
    }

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
