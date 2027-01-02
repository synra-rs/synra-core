//! Proposal and bounded block window, driven by receiver acknowledgements.

use synra_protocol::ids::TraceId;
use super::acknowledgements::Acknowledgements;

use crate::link::PeerLink;
use crate::transfer::{AcknowledgedProgress, TransferSender};

use super::super::types::{SessionError, SessionEvent};
use super::super::wire::{Message, envelope_for};
use super::control::Control;
use super::prepared::{SendContext, SendOptions, check_transfer};

/// Maximum blocks awaiting acknowledgement; reads free slots before more writes.
pub const WINDOW_BLOCKS: usize = 4;

/// Proposes a transfer and reports what was proposed.
///
/// # Errors
/// Returns an envelope or link failure.
pub fn propose(
    link: &mut PeerLink,
    sender: &TransferSender,
    trace_id: TraceId,
    sent_at_ms: i64,
) -> Result<SessionEvent, SessionError> {
    propose_with_approval(link, sender, trace_id, sent_at_ms, false)
}

pub(super) fn propose_with_approval(
    link: &mut PeerLink,
    sender: &TransferSender,
    trace_id: TraceId,
    sent_at_ms: i64,
    wait_for_approval: bool,
) -> Result<SessionEvent, SessionError> {
    let mut request = sender.request();
    request.wait_for_approval |= wait_for_approval;
    request.block_acks = true;
    let envelope = envelope_for(
        Message::Request,
        link.local(),
        link.peer(),
        trace_id,
        sent_at_ms,
        &request,
    )?;
    link.send(&envelope)?;
    Ok(SessionEvent::Proposed {
        transfer_id: sender.transfer_id(),
        byte_length: request.byte_length,
        total_blocks: u32::try_from(sender.blocks().len()).unwrap_or(u32::MAX),
    })
}

/// Sends and awaits acknowledgement for every block, without proposing or completing.
///
/// Full host workflows should use [super::send_prepared] instead.
///
/// # Errors
/// Returns deadline expiry, peer refusal, invalid progress, or a file/link failure.
pub fn send_blocks(
    link: &mut PeerLink,
    sender: &mut TransferSender,
    deadline: std::time::Instant,
) -> Result<Vec<SessionEvent>, SessionError> {
    let previous = link.timeout_overrides();
    let options = SendOptions::new(TraceId::new(), 0, deadline);
    let mut context = SendContext::new(options, || false, |_| {}, link.write_deadline());
    let outcome = send_observed(link, sender, &mut context);
    link.set_read_timeout(previous.0);
    link.set_write_timeout(previous.1);
    outcome
}

pub(super) fn send_observed(
    link: &mut PeerLink,
    sender: &mut TransferSender,
    context: &mut SendContext<impl Fn() -> bool, impl FnMut(AcknowledgedProgress)>,
) -> Result<Vec<SessionEvent>, SessionError> {
    let total = u32::try_from(sender.blocks().len()).unwrap_or(u32::MAX);
    let mut pending = sender.outstanding().into_iter().peekable();
    // Only the bounded active window needs repair bookkeeping.
    let mut in_flight: Vec<(u32, bool)> = Vec::with_capacity(WINDOW_BLOCKS);
    let mut events = Vec::new();
    let mut acks = Acknowledgements::new(total);
    let mut data = Vec::new();
    loop {
        while in_flight.len() < WINDOW_BLOCKS {
            let Some(index) = pending.next() else { break };
            context.prepare_write(link)?;
            sender.read_block_into(index, &mut data)?;
            link.send_chunk(index, &data)?;
            sender.mark_sent(index);
            in_flight.push((index, false));
        }
        if in_flight.is_empty() && pending.peek().is_none() {
            return Ok(events);
        }
        let Some(control) = context.read(link)? else {
            continue;
        };
        let previous = acks.count;
        match control {
            Control::Block(ack) => acks.block(sender, &ack)?,
            Control::Progress(progress) => acks.snapshot(sender, progress)?,
            Control::Abort(notice) => {
                check_transfer(notice.transfer_id, sender.transfer_id())?;
                return Err(SessionError::Aborted {
                    reason: notice.reason,
                });
            }
            Control::Complete(confirmation) => {
                check_transfer(confirmation.transfer_id, sender.transfer_id())?;
                return Err(SessionError::Payload {
                    message: "complete",
                    why: "confirmation arrived before the sender completed".to_owned(),
                });
            }
        };
        if acks.count > previous {
            context.advanced(sender.acknowledged_progress(&acks.bitmap, acks.count));
        }
        in_flight.retain(|(index, _)| !acks.bitmap.contains(*index));
        if let Some(highest) = acks.highest {
            let mut repaired = Vec::new();
            for (index, already_repaired) in &mut in_flight {
                if *index < highest && !*already_repaired {
                    context.prepare_write(link)?;
                    sender.read_block_into(*index, &mut data)?;
                    link.send_chunk(*index, &data)?;
                    *already_repaired = true;
                    repaired.push(*index);
                }
            }
            if !repaired.is_empty() {
                events.push(SessionEvent::Resend {
                    transfer_id: sender.transfer_id(),
                    missing: repaired,
                });
            }
        }
    }
}
