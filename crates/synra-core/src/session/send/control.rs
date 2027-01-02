//! Typed receiver messages; unrelated traffic cannot complete a transfer.

use synra_protocol::session::{TransferAbort, TransferComplete, TransferProgress};

use super::super::types::SessionError;
use super::super::wire::{Message, classify, payload_of};
use crate::link::{Inbound, LinkError, PeerLink};

/// The sender opts in on its proposal. Each index names one stored block,
/// never a cumulative prefix, so an out-of-order block cannot cover a gap.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct BlockAck {
    pub transfer_id: synra_protocol::ids::TransferId,
    pub block: u32,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Progress {
    Block(BlockAck),
    Snapshot(TransferProgress),
}

pub(super) enum Control {
    Block(BlockAck),
    Progress(TransferProgress),
    Complete(TransferComplete),
    Abort(TransferAbort),
}

pub(super) fn read_control(
    link: &mut PeerLink,
    trace: Option<synra_protocol::TraceId>,
) -> Result<Option<Control>, SessionError> {
    match link.receive_inbound() {
        Err(LinkError::TimedOut) => Ok(None),
        Err(error) => Err(error.into()),
        Ok(Inbound::Block { .. }) => Err(SessionError::Payload {
            message: "control",
            why: "a block arrived at the sending end".to_owned(),
        }),
        Ok(Inbound::Envelope(e))
            if trace.is_some_and(|id| {
                e.trace_id != id || e.from != link.peer() || e.target != link.local()
            }) =>
        {
            Err(SessionError::Payload {
                message: "control",
                why: "unrelated receiver response".into(),
            })
        }
        Ok(Inbound::Envelope(envelope)) => match classify(&envelope) {
            Some(Message::Progress) => Ok(Some(match payload_of(&envelope, "progress")? {
                Progress::Block(ack) => Control::Block(ack),
                Progress::Snapshot(progress) => Control::Progress(progress),
            })),
            Some(Message::Complete) => {
                Ok(Some(Control::Complete(payload_of(&envelope, "complete")?)))
            }
            Some(Message::Abort) => Ok(Some(Control::Abort(payload_of(&envelope, "abort")?))),
            _ => Err(SessionError::Payload {
                message: "control",
                why: format!("unexpected event {}", envelope.event),
            }),
        },
    }
}
