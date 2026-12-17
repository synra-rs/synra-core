//! Closed component vocabulary for native hosts. The input is a flat list so even
//! malformed graphs can be checked and dropped without following recursive links.
//! Callers lifting an untrusted guest result must also budget allocations at that boundary.

mod validate;

#[cfg(test)]
mod tests;

use std::{collections::HashMap, sync::Arc};

/// Maximum records per snapshot, including layout nodes.
pub const MAX_NODES: usize = 512;
/// Longest permitted root-to-leaf path, counting the root as one.
pub const MAX_DEPTH: usize = 24;
/// Maximum direct children of one layout.
pub const MAX_CHILDREN: usize = 64;
/// Sum of visible UTF-8 bytes in a snapshot.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes in a text paragraph.
pub const MAX_PARAGRAPH_BYTES: usize = 4096;
/// Maximum UTF-8 bytes in a status or control label.
pub const MAX_LABEL_BYTES: usize = 128;

/// A semantic control. Presentation, accessibility and system effects belong to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    /// Ordered, nonempty group of child IDs.
    Column(Box<[u32]>),
    /// Read-only paragraph.
    Text(Arc<str>),
    /// Short status with neutral presentation.
    Status(Arc<str>),
    /// Local activation. A binding grants no host capabilities.
    Button {
        /// Visible text and accessible name.
        label: Arc<str>,
        /// Disabled controls cannot dispatch an event.
        enabled: bool,
        /// Literal name declared for this plugin entry point.
        binding: Box<str>,
    },
}

/// A proposed component with a stable, view-local identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Local identity, independent of vector position.
    pub id: u32,
    /// Component attributes and any child references.
    pub component: Component,
}

/// Untrusted description. Only a successful [validation](Tree::validate) creates a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    /// Identifier of the single entry node.
    pub root: u32,
    /// Records in arbitrary order. Only a column determines paint order.
    pub nodes: Vec<Node>,
}

/// Host-side refusal, with no guest text or paths.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidView {
    /// Empty or oversized tree.
    #[error("invalid view node count")]
    Size,
    /// Ambiguous identity.
    #[error("duplicate view node")]
    DuplicateId,
    /// Empty or over-wide layout.
    #[error("invalid child count")]
    Children,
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

    /// Resolve an enabled button against this snapshot, ignoring any caller-supplied name.
    pub fn activation(&self, id: u32) -> Option<&str> {
        match self.component(id)? {
            Component::Button {
                enabled: true,
                binding,
                ..
            } => Some(binding),
            _ => None,
        }
    }
}
