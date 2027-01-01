//! Classify the first application envelope on an interruptible connection.
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use super::push::{FilePush, Route};
use synra_protocol::envelope::Envelope;
use synra_protocol::ids::DeviceId;
use synra_protocol::session::{TransferAbortReason, TransferRequest};

use super::{PairingResult, connection::accept_hello, pairing::answer_pairing};
use crate::supervisor::Cancellation;
use crate::{Message, PeerLink, Received, Receiving, SessionError, SharedHost};

use crate::session::receive::{confirm, failure_reason};
use crate::transfer::{MAX_BLOCKS, TransferError};
const IDLE: Duration = Duration::from_secs(120);

/// A pairing round has its own user decision. Files still need host approval.
pub enum IncomingRequest {
    /// The pairing service has finished processing the peer's request.
    Pairing(PairingResult),
    /// The dedicated input link has ended or was refused. Consent and cleanup
    /// belong to the registered receiver, never to a plugin event handler.
    Input,
    /// No file or block plan has been created yet.
    Transfer(Box<IncomingTransfer>),
    /// A file sender that must authenticate before revealing its proposal.
    Push(Box<FilePush>),
    /// A scoped event or a single-package setup question awaiting pairing checks.
    Plugin(Box<super::IncomingPluginEvent>),
}

/// A single, still unanswered proposal. Neither an asserted peer ID nor
/// the file name is sufficient authority to store bytes.
pub struct IncomingTransfer {
    link: PeerLink,
    address: SocketAddr,
    envelope: Envelope,
    request: TransferRequest,
}

/// Accept one handshake and route the first envelope without retaining a session.
///
/// # Errors
/// Rejects blocked peers, invalid proposals and unsupported events.
/// The caller must check the current pairing record and ask for consent.
pub fn receive_request(
    host: &SharedHost,
    stream: TcpStream,
    data_dir: &Path,
    stop: &Cancellation,
) -> Result<IncomingRequest, String> {
    let address = stream.peer_addr().map_err(|e| e.to_string())?;
    let mut link = accept_hello(
        host,
        stream,
        data_dir,
        synra_protocol::limits::HELLO_TIMEOUT,
        Some(stop),
    )?
    .into_link();
    let peer = link.peer();
    let envelope = link.receive().map_err(|e| e.to_string())?;
    if envelope.from != peer {
        return Err("request identity does not match the handshake".into());
    }
    if envelope.event.as_str() == super::revocation::EVENT {
        let outcome = super::revocation::receive(&mut link, &envelope, data_dir);
        return Ok(IncomingRequest::Pairing(outcome));
    }
    if envelope.event.as_str() == synra_protocol::pairing::PAIR_REQUEST {
        let desk = host.lock().pairing();
        return Ok(IncomingRequest::Pairing(answer_pairing(
            &mut link, &desk, &envelope, data_dir, &peer,
        )));
    }
    if envelope.event.as_str() == crate::input::OPEN_EVENT {
        if envelope.target != link.local() || envelope.reply_to.is_some() {
            return Err("invalid input request".into());
        }
        crate::input::serve_if_requested(host, &mut link, &envelope);
        return Ok(IncomingRequest::Input);
    }
    if envelope.event.as_str() == super::pull::OPEN
        || envelope.event.plugin_scope().is_some()
        || envelope.event.as_str() == synra_protocol::event::events::PLUGIN_STATUS_REQUEST
    {
        return Ok(IncomingRequest::Plugin(Box::new(
            super::IncomingPluginEvent { link, envelope },
        )));
    }
    if envelope.event.as_str() == super::push::OPEN {
        return FilePush::new(link, address, &envelope).map(|p| IncomingRequest::Push(Box::new(p)));
    }
    proposal(link, address, envelope, Route::Package)
        .map(|file| IncomingRequest::Transfer(Box::new(file)))
}

pub(super) fn proposal(
    link: PeerLink,
    address: SocketAddr,
    envelope: Envelope,
    route: Route<'_>,
) -> Result<IncomingTransfer, String> {
    if crate::classify(&envelope) != Some(Message::Request) {
        return Err("unsupported request".into());
    }
    let payload = envelope
        .payload
        .as_ref()
        .ok_or("missing transfer proposal")?;
    let request: TransferRequest =
        serde_json::from_str(payload.get()).map_err(|e| e.to_string())?;
    if envelope.target != link.local()
        || envelope.reply_to.is_some()
        || envelope.from != link.peer()
        || !route.accepts(&request)
        || !valid_plan(request.byte_length, request.chunk_size)
    {
        return Err("invalid transfer proposal".into());
    }
    Ok(IncomingTransfer {
        link,
        address,
        envelope,
        request,
    })
}

const fn valid_plan(bytes: u64, chunk: u32) -> bool {
    chunk > 0
        && chunk as usize <= crate::transfer::MAX_CHUNK_SIZE
        && bytes.div_ceil(chunk as u64) <= MAX_BLOCKS
}

impl IncomingTransfer {
    /// Device ID asserted during the handshake.
    #[must_use]
    pub const fn peer(&self) -> DeviceId {
        self.link.peer()
    }

    /// Remote address observed on the accepted socket.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Proposed metadata for the host's approval prompt.
    #[must_use]
    pub const fn request(&self) -> &TransferRequest {
        &self.request
    }

    /// Wait briefly for a withdrawal while the foreground user is deciding.
    /// Only interactive senders promise silence before approval. A disconnect,
    /// abort or premature data ends the proposal without creating a file.
    pub fn sender_waiting(&mut self) -> bool {
        if !self.request.wait_for_approval {
            return true;
        }
        let previous = self.link.timeout_overrides().0;
        self.link.set_read_timeout(Some(Duration::from_millis(100)));
        let result = self.link.receive_inbound();
        self.link.set_read_timeout(previous);
        matches!(result, Err(crate::LinkError::TimedOut))
    }

    /// Tell the sender no bytes will be accepted.
    ///
    /// # Errors
    /// Returns a session error if the sender is already gone.
    pub fn refuse(self, now_ms: i64) -> Result<(), SessionError> {
        self.reject(TransferAbortReason::UserCancelled, now_ms)
    }

    /// Report a failed staging allocation after the user has approved reception.
    /// No local storage details cross the wire.
    ///
    /// # Errors
    /// Returns a session error if the peer cannot receive the abort.
    pub fn storage_unavailable(self, now_ms: i64) -> Result<(), SessionError> {
        self.reject(TransferAbortReason::IoError, now_ms)
    }

    /// Reject an offer before receipt with a typed reason, without disclosing host data.
    ///
    /// # Errors
    /// Returns an error if the peer is already gone.
    pub fn reject(mut self, reason: TransferAbortReason, now_ms: i64) -> Result<(), SessionError> {
        crate::abort(
            &mut self.link,
            self.request.transfer_id,
            reason,
            self.envelope.trace_id,
            now_ms,
        )?;
        Ok(())
    }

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
                Received::Block { duplicate, .. } => {
                    crate::report_progress(&mut self.link, receiving.receiver(), trace, clock())?;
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

#[cfg(test)]
mod publication;

#[cfg(test)]
mod tests {
    use super::{MAX_BLOCKS, valid_plan};

    #[test]
    fn reject_expensive_plans_before_prompting_or_sizing_a_file() {
        assert!(valid_plan(0, 256));
        assert!(valid_plan(MAX_BLOCKS * 1024, 1024));
        assert!(!valid_plan(MAX_BLOCKS * 1024 + 1, 1024));
        assert!(!valid_plan(u64::MAX, 1));
        assert!(!valid_plan(1, 0));
        assert!(!valid_plan(1, u32::MAX));
    }
}
