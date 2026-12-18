//! Platform independent UI policy for Synra plugins.
//!
//! Native adapters consume [validated trees](view::View). Only the host resolves
//! activation bindings. The native surface has no document, page token or IPC bridge.
//!
//! Package extraction validates a bounded ZIP snapshot before creating files.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Test code is exempt from the no-panic rules; see `synra-protocol` for the reasoning.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::needless_pass_by_value,
    )
)]

pub mod artifact;
pub mod view;
