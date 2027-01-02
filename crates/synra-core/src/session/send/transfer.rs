//! Reporting progress, completing a transfer, and aborting one.

use synra_protocol::session::{TransferAbort, TransferAbortReason, TransferComplete};

use crate::link::PeerLink;

use super::super::types::{SessionError, SessionEvent};
use super::super::wire::{Message, envelope_for};
use crate::transfer::{TransferReceiver, TransferSender};
use synra_protocol::ids::{TraceId, TransferId};
use synra_protocol::session::TransferProgress;

/// Announces that every block has been sent.
///
/// # Errors
///
/// [`SessionError`] when the envelope cannot be built or the write fails.
pub fn complete(
    link: &mut PeerLink,
    sender: &TransferSender,
    trace_id: TraceId,
    sent_at_ms: i64,
) -> Result<SessionEvent, SessionError> {
    let complete = TransferComplete {
        transfer_id: sender.transfer_id(),
        digest: sender.digest().as_sri().clone(),
    };
    let envelope = envelope_for(
        Message::Complete,
        link.local(),
        link.peer(),
        trace_id,
        sent_at_ms,
        &complete,
    )?;
    link.send(&envelope)?;
    Ok(SessionEvent::CompleteSent {
        transfer_id: sender.transfer_id(),
    })
}

pub(crate) fn report_block(
    link: &mut PeerLink,
    transfer_id: TransferId,
    block: u32,
    trace_id: TraceId,
    sent_at_ms: i64,
) -> Result<(), SessionError> {
    let ack = super::control::BlockAck { transfer_id, block };
    let envelope = envelope_for(
        Message::Progress,
        link.local(),
        link.peer(),
        trace_id,
        sent_at_ms,
        &ack,
    )?;
    link.send(&envelope)?;
    Ok(())
}

/// Reports which blocks have arrived.
///
/// Only the sender knows which absent blocks have actually been sent. It
/// computes repairs within its active window. Building and discarding the
/// full list of missing indices here would scan the file plan on every ACK.
///
/// # Errors
///
/// [`SessionError`] when the envelope cannot be built or the write fails.
pub fn report_progress(
    link: &mut PeerLink,
    receiver: &TransferReceiver,
    trace_id: TraceId,
    sent_at_ms: i64,
) -> Result<(), SessionError> {
    let progress = TransferProgress {
        transfer_id: receiver.transfer_id(),
        received: receiver.bitmap().as_bytes().to_vec(),
        total_blocks: receiver.bitmap().total_blocks(),
        bytes_received: receiver.bytes_received(),
    };
    let envelope = envelope_for(
        Message::Progress,
        link.local(),
        link.peer(),
        trace_id,
        sent_at_ms,
        &progress,
    )?;
    link.send(&envelope)?;
    Ok(())
}

/// Tells the peer the transfer is over.
///
/// # Errors
///
/// [`SessionError`] when the envelope cannot be built or the write fails.
pub fn abort(
    link: &mut PeerLink,
    transfer_id: TransferId,
    reason: TransferAbortReason,
    trace_id: TraceId,
    sent_at_ms: i64,
) -> Result<SessionEvent, SessionError> {
    let abort = TransferAbort {
        transfer_id,
        reason,
    };
    let envelope = envelope_for(
        Message::Abort,
        link.local(),
        link.peer(),
        trace_id,
        sent_at_ms,
        &abort,
    )?;
    link.send(&envelope)?;
    Ok(SessionEvent::Aborted {
        transfer_id,
        reason,
    })
}
