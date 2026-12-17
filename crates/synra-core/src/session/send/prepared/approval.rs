//! A receiver opens the transfer window only after an explicit decision.
use super::{
    AcknowledgedProgress, Control, Instant, PeerLink, SendContext, SessionError, TransferSender,
    check_transfer,
};

impl<C: Fn() -> bool, P: FnMut(AcknowledgedProgress)> SendContext<C, P> {
    pub(super) fn await_approval(
        &mut self,
        link: &mut PeerLink,
        sender: &TransferSender,
    ) -> Result<(), SessionError> {
        let blocks = sender.blocks().len();
        loop {
            match self.read(link)? {
                None => {}
                Some(Control::Abort(notice)) => {
                    check_transfer(notice.transfer_id, sender.transfer_id())?;
                    return Err(SessionError::Aborted {
                        reason: notice.reason,
                    });
                }
                Some(Control::Progress(p))
                    if p.bytes_received == 0
                        && p.total_blocks as usize == blocks
                        && p.received.len() == blocks.div_ceil(8)
                        && p.received.iter().all(|byte| *byte == 0) =>
                {
                    check_transfer(p.transfer_id, sender.transfer_id())?;
                    self.last_progress = Instant::now();
                    return Ok(());
                }
                Some(_) => {
                    return Err(SessionError::Payload {
                        message: "transfer approval",
                        why: "expected an empty progress bitmap".into(),
                    });
                }
            }
        }
    }
}
