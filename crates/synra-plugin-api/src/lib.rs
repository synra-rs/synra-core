//! The plugin contract.
//!
//! This crate is **stable**. Everything public here is something a plugin depends on, so a change is a
//! breaking change and follows the process in the stability document rather than an ordinary release.
//!
//! Three things live here:
//!
//! * [`manifest`] — what an author declares, and the checks that hold them to it.
//! * The host call surface a plugin sees, so a plugin and the kernel agree on the shape.
//! * [`publisher`] — the signature on a published package, and the two facts a user's trust decision needs: which key
//!   signed this, and whether this device has seen that key before for that name.
//!
//! What does **not** live here: the Wasm host, the loader and the instance pool. Those are the kernel's, and
//! keeping them out means a plugin author's dependency tree contains the contract and nothing else.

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

pub mod boundary;
pub mod gestures;
pub mod manifest;
pub mod payload;
pub mod publisher;
pub mod revocation;
pub mod update;
pub mod view;

pub use boundary::{DeviceKind, DevicePlatform, DeviceTarget, LogLevel, Outcome};
pub use manifest::{
    ActionDeclaration, CapabilityDeclaration, ComposeDependency, EventDeclaration,
    HandleDeclaration, HeadlessRuntime, Manifest, ManifestContext, ManifestError, Publisher,
    ResourceHints, Runtime, SdkRequirement, UiRuntime, manifest_digest, to_project_slug,
};
pub use publisher::{
    ALGORITHM, Digests, Fingerprint, PluginTrust, PublisherTrustStore, SIGNATURE_FILE,
    SIGNATURE_VERSION, SignatureCheck, SignatureError, SignatureFile, SigningSubject, Untrusted,
    VerifyOutcome, check,
};
