//! Terminal messages for a transfer.
use super::types::SriDigest;
use crate::ids::TransferId;
use serde::{Deserialize, Serialize};

/// The sender's assertion that a transfer is complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferComplete {
    /// Which transfer.
    pub transfer_id: TransferId,
    /// The digest, repeated. The receiver compares it with the one in the request rather than
    /// trusting the later message alone.
    pub digest: SriDigest,
}

/// Why a transfer ended badly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TransferAbortReason {
    /// The user stopped it.
    UserCancelled,
    /// The bytes did not match the declared digest.
    DigestMismatch,
    /// The object is larger than the receiver accepts.
    TooLarge,
    /// A read or write failed.
    IoError,
    /// No progress for longer than the idle timeout.
    IdleTimeout,
    /// The transfer ran longer than the total timeout.
    TotalTimeout,
    /// The receiver declined.
    PeerRejected,
    /// No matching installed plugin on the receiving device.
    PluginMissing,
    /// The recipient cannot currently handle files.
    PluginUnavailable,
    /// The recipient has no grant to receive files.
    PluginDenied,
    /// The receiving plugin's private space cannot fit this file.
    FileQuota,
}

impl TransferAbortReason {
    /// Whether restarting could help.
    ///
    /// The distinction drives whether the interface offers a retry button: offering one for a digest
    /// mismatch would invite the user to repeat a failure that will happen again.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::IoError | Self::IdleTimeout | Self::TotalTimeout)
    }

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserCancelled => "user_cancelled",
            Self::DigestMismatch => "digest_mismatch",
            Self::TooLarge => "too_large",
            Self::IoError => "io_error",
            Self::IdleTimeout => "idle_timeout",
            Self::TotalTimeout => "total_timeout",
            Self::PeerRejected => "peer_rejected",
            Self::PluginMissing => "plugin_missing",
            Self::PluginUnavailable => "plugin_unavailable",
            Self::PluginDenied => "plugin_denied",
            Self::FileQuota => "file_quota",
        }
    }
}

/// A transfer being given up on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransferAbort {
    /// Which transfer.
    pub transfer_id: TransferId,
    /// Why.
    pub reason: TransferAbortReason,
}
