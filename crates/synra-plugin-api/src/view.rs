//! Engine-independent native view data and budgets shared by lifting and validation.
use std::sync::Arc;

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
    /// Host-controlled recipient confirmation and native single-file picker.
    SelectFile {
        /// Proposed peer. A host still checks current pairing, route and permissions.
        target: synra_protocol::DeviceId,
        /// Event invoked once with the resulting handle.
        binding: Box<str>,
    },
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

/// Calls originating in a host-owned view session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewCall {
    /// Load an entry with current presentation preferences.
    Open {
        /// Public view ID.
        id: u64,
        /// Manifest entry.
        entry: String,
        /// Host language tag.
        language: String,
        /// Whether the current theme is dark.
        dark: bool,
    },
    /// Rebuild a snapshot from current state.
    Read(u64),
    /// Activate a control from the current published tree.
    Interact {
        /// Public view ID.
        id: u64,
        /// Stable node ID.
        node: u32,
        /// Local name resolved by the host.
        binding: String,
        /// Unique request within this view.
        request: u64,
        /// One-time host selection, scoped to the approved destination.
        attachment: Option<synra_protocol::RequestId>,
    },
    /// Release guest-local resources for a view.
    Close(u64),
}

/// Presentation change requested after an interaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewEffect {
    /// Keep the published contents.
    Unchanged,
    /// Read and validate a fresh snapshot.
    Refresh,
    /// Ask the foreground host to review the peer bound to a status receipt.
    RequestSync(synra_protocol::RequestId),
}
