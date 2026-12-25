//! Engine-independent native view data and budgets shared by lifting and validation.
use std::sync::Arc;

/// Maximum records per snapshot, including layout nodes.
pub const MAX_NODES: usize = 512;
/// Longest permitted root-to-leaf path, counting the root as one.
pub const MAX_DEPTH: usize = 24;
/// Maximum direct children of one layout.
pub const MAX_CHILDREN: usize = 64;
/// Allowed width of a native button grid.
pub const GRID_COLUMNS: std::ops::RangeInclusive<u8> = 2..=5;
/// Maximum outstanding read deadlines from a single page.
pub const MAX_REFRESH_TIMES: usize = 16;
/// Sum of visible UTF-8 bytes in a snapshot.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 bytes in a text paragraph.
pub const MAX_PARAGRAPH_BYTES: usize = 4096;
/// Maximum UTF-8 bytes in a status or control label.
pub const MAX_LABEL_BYTES: usize = 128;
/// Upper bound on a single submitted draft in UTF-8 bytes.
pub const MAX_SUBMISSION_BYTES: u32 = 4096;
/// Editors retain local undo history and input method state.
pub const MAX_EDITORS: usize = 8;

/// Layout roles with host-provided visual treatment. None changes permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupRole {
    /// Labelled group of controls.
    Section,
    /// List of records in reading order.
    ItemList,
    /// Actions for the selected record.
    Menu,
    /// Primary control with detail and related actions.
    ActionRow,
    /// Device summary.
    Device,
    /// Copy action.
    Copy,
    /// Paste action.
    Paste,
    /// Upload action.
    Upload,
    /// Download action.
    Download,
}

/// A semantic control. Presentation, accessibility and system effects belong to the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    /// Ordered, nonempty group of child IDs.
    Column(Box<[u32]>),
    /// Ordered children with a controlled layout.
    Group {
        /// Layout and optional icon.
        role: GroupRole,
        /// Ordered child IDs.
        children: Box<[u32]>,
    },
    /// Determinate percentage, zero through one hundred.
    Progress(u8),
    /// Short message about a recent action.
    Feedback(Arc<str>),
    /// One local navigation control in the root column.
    Navigation {
        /// True for system back, false for a manifest toolbar action.
        back: bool,
        /// Child page title or toolbar label.
        label: Arc<str>,
        /// Only enabled entries may be invoked.
        enabled: bool,
        /// Local event declared by this view.
        binding: Box<str>,
    },
    /// A bounded set of action buttons in reading order.
    Grid {
        /// Preferred number of columns on a sufficiently wide surface.
        columns: u8,
        /// IDs of button nodes in row-major order.
        children: Box<[u32]>,
    },
    /// Read-only paragraph.
    Text(Arc<str>),
    /// Short status with neutral presentation.
    Status(Arc<str>),
    /// One capture area. The host checks the peer and session independently of the tree.
    GestureSurface {
        /// Proposed peer, never a connection credential.
        target: synra_protocol::DeviceId,
        /// Maximum number of concurrent contacts.
        limit: u8,
    },
    /// Single-line text editor and explicit submit action.
    EditText {
        /// Visible label and accessible name.
        label: Arc<str>,
        /// Event receiving only submitted text.
        binding: Box<str>,
        /// Maximum UTF-8 size accepted for this field.
        max_bytes: u32,
    },
    /// Host-controlled recipient confirmation and native single-file picker.
    SelectFile {
        /// Proposed peer. A host still checks current pairing, route and permissions.
        target: synra_protocol::DeviceId,
        /// Event invoked once with the resulting handle.
        binding: Box<str>,
    },
    /// Request one file on the foreground user's behalf.
    RequestFile {
        /// Proposed device. The host binds the response to this peer.
        target: synra_protocol::DeviceId,
        /// Localized action description.
        label: Arc<str>,
        /// The user-activated request handler.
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

/// Payload chosen by the host for one control.
#[derive(Clone, PartialEq, Eq)]
pub enum ViewInput {
    /// Explicit button activation.
    Press,
    /// One-time host selection, scoped to the approved destination.
    Attachment(synra_protocol::RequestId),
    /// A submitted draft. Do not include its contents in logs or errors.
    Submitted(String),
}

impl std::fmt::Debug for ViewInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Press => "Press",
            Self::Attachment(_) => "Attachment",
            Self::Submitted(_) => "Submitted",
        })
    }
}

/// Validate submitted text at both the UI boundary and the guest dispatch boundary.
#[must_use]
pub fn valid_submission(text: &str, max_bytes: u32) -> bool {
    (1..=MAX_SUBMISSION_BYTES).contains(&max_bytes)
        && text.len() <= max_bytes as usize
        && !text.trim().is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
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
        /// One payload consistent with the published control.
        input: ViewInput,
    },
    /// Release guest-local resources for a view.
    Close(u64),
}

/// Presentation change requested after an interaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ViewEffect {
    /// Keep the published contents.
    Unchanged,
    /// Read and validate a fresh snapshot.
    Refresh,
    /// Ask the foreground host to review the peer bound to a status receipt.
    RequestSync(synra_protocol::RequestId),
    /// Refresh immediately and schedule one more read at a host-local monotonic deadline.
    RefreshAt(u64),
    /// Refresh now and replace the list of additional host-local deadlines.
    RefreshSchedule(Box<[u64]>),
}
