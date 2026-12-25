//! Closed component vocabulary for native hosts. The input is a flat list so even
//! malformed graphs can be checked and dropped without following recursive links.
//! Callers lifting an untrusted guest result must also budget allocations at that boundary.

mod validate;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
pub use synra_plugin_api::view::{
    Component, GroupRole, MAX_CHILDREN, MAX_DEPTH, MAX_EDITORS, MAX_LABEL_BYTES, MAX_NODES,
    MAX_PARAGRAPH_BYTES, MAX_SUBMISSION_BYTES, MAX_TEXT_BYTES, Node, valid_submission,
};

/// Untrusted description. Only a successful [validation](Tree::validate) creates a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    /// Identifier of the single entry node.
    pub root: u32,
    /// Records in arbitrary order. Containers determine paint order.
    pub nodes: Vec<Node>,
}

/// Host-side refusal, with no guest text or paths.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidView {
    /// The installed package did not request this control for the selected role.
    #[error("undeclared native view component: {0:?}")]
    Undeclared(synra_plugin_api::manifest::ViewFeature),
    /// More than one capture area or an unsupported contact limit.
    #[error("invalid gesture surface")]
    GestureSurface,
    /// Empty or oversized tree.
    #[error("invalid view node count")]
    Size,
    /// Invalid or ambiguous toolbar or back control.
    #[error("invalid view navigation")]
    Navigation,
    /// Ambiguous identity.
    #[error("duplicate view node")]
    DuplicateId,
    /// Empty or over-wide layout.
    #[error("invalid child count")]
    Children,
    /// Unsupported column count or non-button grid content.
    #[error("invalid button grid")]
    Grid,
    /// Reference to an absent root or child.
    #[error("unknown view node")]
    MissingNode,
    /// Cyclic, disconnected, repeated or shared branch.
    #[error("view must be a single rooted tree")]
    Graph,
    /// Path beyond the allowed nesting limit.
    #[error("view nesting exceeds the depth limit")]
    Depth,
    /// Empty, misleading or too long for the control.
    #[error("invalid view text")]
    InvalidLabel,
    /// Overall visible text exceeds the budget.
    #[error("view text exceeds the byte limit")]
    TextBudget,
    /// The number of editors or a field limit exceeds host policy.
    #[error("invalid text entry budget")]
    EditorBudget,
    /// Undeclared or malformed local event.
    #[error("invalid view binding")]
    Binding,
}

/// Complete, immutable snapshot shared by native adapters.
#[derive(Debug, PartialEq, Eq)]
pub struct View {
    root: u32,
    nodes: HashMap<u32, Component>,
}

impl View {
    /// Start traversal here.
    pub const fn root(&self) -> u32 {
        self.root
    }

    /// Look up one validated component without scanning its peers.
    pub fn component(&self, id: u32) -> Option<&Component> {
        self.nodes.get(&id)
    }

    /// Only already validated entries can own native editing state.
    pub fn editors(&self) -> impl Iterator<Item = (u32, &Component)> {
        self.nodes.iter().filter_map(|(&id, component)| {
            matches!(component, Component::EditText { .. }).then_some((id, component))
        })
    }

    /// The unique root toolbar or back control, with its current label and binding.
    pub fn navigation(&self, back: bool) -> Option<(u32, &str, &str, bool)> {
        let Component::Column(ids) = self.component(self.root)? else {
            return None;
        };
        ids.iter().find_map(|&id| match self.component(id)? {
            Component::Navigation {
                back: kind,
                label,
                binding,
                enabled,
            } if *kind == back => Some((id, label.as_ref(), binding.as_ref(), *enabled)),
            _ => None,
        })
    }

    /// Resolve an enabled control against this snapshot, ignoring any caller-supplied name.
    pub fn activation(&self, id: u32) -> Option<&str> {
        match self.component(id)? {
            Component::Button {
                enabled: true,
                binding,
                ..
            }
            | Component::Navigation {
                enabled: true,
                binding,
                ..
            }
            | Component::RequestFile { binding, .. }
            | Component::SelectFile { binding, .. }
            | Component::EditText { binding, .. } => Some(binding),
            _ => None,
        }
    }
}
