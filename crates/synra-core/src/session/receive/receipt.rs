//! The wire receipt acknowledges the verified object after local publication.
use synra_protocol::ids::{TraceId, TransferId};
use synra_protocol::session::{SriDigest, TransferAbortReason, TransferComplete};

use crate::link::PeerLink;
use crate::transfer::TransferError;

use super::super::types::SessionError;
use super::super::wire::{Message, envelope_for};

pub(crate) fn confirm(
    link: &mut PeerLink,
    transfer_id: TransferId,
    digest: &SriDigest,
    trace: TraceId,
    now_ms: i64,
) -> Result<(), SessionError> {
    let confirmation = TransferComplete {
        transfer_id,
        digest: digest.clone(),
    };
    let reply = envelope_for(
        Message::Complete,
        link.local(),
        link.peer(),
        trace,
        now_ms,
        &confirmation,
    )?;
    link.send(&reply)?;
    Ok(())
}

// Keep paths, OS details and digest values local.
pub(crate) const fn failure_reason(error: &TransferError) -> TransferAbortReason {
    match error {
        TransferError::DigestMismatch { .. } | TransferError::CompletionMismatch { .. } => {
            TransferAbortReason::DigestMismatch
        }
        _ => TransferAbortReason::IoError,
    }
}
