//! Classify the first application envelope on an interruptible connection.
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use super::push::{FilePush, Route};
use synra_protocol::envelope::Envelope;
use synra_protocol::ids::DeviceId;
use synra_protocol::session::{TransferAbortReason, TransferRequest};

use super::{PairingResult, connection::accept_hello, pairing::answer_pairing};
use crate::supervisor::Cancellation;
use crate::{Message, PeerLink, SessionError, SharedHost};

mod receive;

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

fn valid_plan(bytes: u64, chunk: u32) -> bool {
    crate::transfer::block_count(bytes, chunk).is_ok()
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
}

#[cfg(test)]
mod publication;

#[cfg(test)]
mod tests;
