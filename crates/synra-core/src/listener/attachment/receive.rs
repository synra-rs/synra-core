//! Stage incoming blocks, verify their contents and acknowledge publication.
use std::path::Path;
use std::time::{Duration, Instant};

use synra_protocol::session::TransferAbortReason;

use super::IncomingTransfer;
use crate::session::receive::{confirm, failure_reason};
use crate::transfer::TransferError;
use crate::{Received, Receiving, SessionError};

const IDLE: Duration = Duration::from_secs(120);

impl IncomingTransfer {
    /// Verify in private staging, close the file, then call `publish` exactly once.
    /// During interactive review, poll the supplied callback to check whether
    /// the sender is still awaiting a receipt. Return `ErrorKind::Interrupted`
    /// to decline publication without disclosing local details.
    /// A sender can only receive success after publication. A lost reply cannot
    /// roll back local storage. The caller owns cleanup on earlier failures.
    ///
    /// # Errors
    /// Returns a session error on timeout, cancellation, I/O or failed verification.
    pub fn receive<T>(
        mut self,
        destination: &Path,
        clock: fn() -> i64,
        progress: impl FnMut(u64),
        publish: impl FnOnce(&mut dyn FnMut() -> bool) -> std::io::Result<T>,
    ) -> Result<T, SessionError> {
        let result = self.stage(destination, clock, progress).and_then(|()| {
            publish(&mut || self.sender_waiting())
                .map_err(|error| TransferError::write(destination, &error).into())
        });
        let trace = self.envelope.trace_id;
        let id = self.request.transfer_id;
        match &result {
            Ok(_) => {
                let _ = confirm(&mut self.link, id, &self.request.digest, trace, clock());
            }
            Err(SessionError::Transfer(error)) => {
                let reason = match error {
                    TransferError::Write {
                        kind: std::io::ErrorKind::Interrupted,
                        ..
                    } => TransferAbortReason::UserCancelled,
                    _ => failure_reason(error),
                };
                let _ = crate::abort(&mut self.link, id, reason, trace, clock());
            }
            Err(_) => {}
        }
        result
    }

    fn stage(
        &mut self,
        destination: &Path,
        clock: fn() -> i64,
        mut progress: impl FnMut(u64),
    ) -> Result<(), SessionError> {
        let trace = self.envelope.trace_id;
        let mut receiving = Receiving::accept(&self.envelope, destination, trace)?;
        // A verified empty bitmap lets an interactive sender begin sending bytes.
        if self.request.wait_for_approval {
            crate::report_progress(&mut self.link, receiving.receiver(), trace, clock())?;
        }
        let mut deadline = Instant::now() + IDLE;
        loop {
            if Instant::now() >= deadline {
                return Err(SessionError::TimedOut);
            }
            match receiving.absorb_staged(&mut self.link, deadline)? {
                Received::Block { index, duplicate } => {
                    if self.request.block_acks {
                        crate::session::send::report_block(
                            &mut self.link,
                            self.request.transfer_id,
                            index,
                            trace,
                            clock(),
                        )?;
                    } else {
                        crate::report_progress(
                            &mut self.link,
                            receiving.receiver(),
                            trace,
                            clock(),
                        )?;
                    }
                    if !duplicate {
                        deadline = Instant::now() + IDLE;
                        progress(receiving.receiver().bytes_received());
                    }
                }
                Received::Verified { .. } => return Ok(receiving.receiver().sync_data()?),
                Received::Ignored if Instant::now() >= deadline => {
                    return Err(SessionError::TimedOut);
                }
                Received::Aborted { reason, .. } => return Err(SessionError::Aborted { reason }),
                _ => {
                    return Err(SessionError::Payload {
                        message: "transfer",
                        why: "unexpected frame".into(),
                    });
                }
            }
        }
    }
}
