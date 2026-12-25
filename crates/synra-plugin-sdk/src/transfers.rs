//! File operations use different identifiers for jobs and selection requests.
use crate::{Error, Outcome, host};

/// Read the current and recent jobs of this installation.
#[must_use]
pub fn list() -> Outcome {
    host::transfer_list()
}

/// A job that supports progress and cancellation.
#[derive(Debug, PartialEq, Eq)]
pub struct TransferId(String);

/// Correlates the selection reply with the host's private action completion.
#[derive(Debug, PartialEq, Eq)]
pub struct SelectionRequestId(String);

impl TransferId {
    /// Restore the opaque ID of a previously submitted job.
    #[must_use]
    pub const fn from_saved(id: String) -> Self {
        Self(id)
    }

    /// Expose the opaque identifier for local persistence.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Read progress under the current plugin's authority.
    #[must_use]
    pub fn status(&self) -> Outcome {
        host::transfer_status(&self.0)
    }

    /// Ask the host to cancel this job.
    #[must_use]
    pub fn cancel(&self) -> Outcome {
        host::transfer_cancel(&self.0)
    }
}

impl SelectionRequestId {
    /// The ticket to match on the private completion event.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// Submit a one-use handle from the file picker.
///
/// # Errors
/// Propagates the host refusal without inventing a job.
pub fn send(handle: &str) -> Result<TransferId, Error> {
    match host::transfer_send(handle) {
        Outcome::Ok(id) => Ok(TransferId(id)),
        Outcome::Err(error) => Err(error),
    }
}

/// Ask for the foreground file during a direct device event.
///
/// # Errors
/// Propagates the host refusal when the action is unavailable.
pub fn selection() -> Result<SelectionRequestId, Error> {
    match host::transfer_selection() {
        Outcome::Ok(id) => Ok(SelectionRequestId(id)),
        Outcome::Err(error) => Err(error),
    }
}
