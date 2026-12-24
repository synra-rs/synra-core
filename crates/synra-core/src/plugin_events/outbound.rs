//! A device send is validated while the caller is executing and checked again
//! after the socket handshake. The sender never waits for a reply inside Wasm.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use synra_protocol::{
    DeviceId, ErrorCode, PluginId, SynraError,
    envelope::{Envelope, OutboundSpec},
};

use super::{
    EVENT_TTL, EventService, REMOTE_RECEIPT_EVENT, RemoteAdmission, context::Execution, policy,
    refusal,
};
use crate::PeerLink;

/// A single-use, bounded event from an executing component, addressed to one peer.
pub struct DeviceEvent {
    service: Arc<EventService>,
    source: Arc<Execution>,
    revision: i64,
    paired_at: i64,
    envelope: Envelope,
    deadline: Instant,
}

impl EventService {
    /// Check ownership, the declared payload schema, send authority and the target relationship.
    /// The host should admit the result to a bounded queue without waiting for network IO.
    ///
    /// # Errors
    /// Rejects missing execution, changed grants, invalid events and unavailable devices.
    pub fn prepare_send(
        self: &Arc<Self>,
        plugin: &PluginId,
        target: DeviceId,
        event: &str,
        payload: &str,
        now_ms: i64,
    ) -> Result<DeviceEvent, SynraError> {
        let deadline = Instant::now() + EVENT_TTL;
        let revision = self.send_revision(plugin)?;
        let validated = self.validate_emission(plugin, event, payload, Some(target))?;
        let paired_at = self.pairing(target)?;
        let spec = OutboundSpec {
            event: validated.event,
            target,
            from: self.local_id()?,
            trace_id: synra_observe::trace_scope::current().unwrap_or_default(),
            sent_at_ms: now_ms,
            ttl_ms: None,
        };
        let envelope = Envelope::outbound(spec, Some(&validated.value)).map_err(policy::invalid)?;
        Ok(DeviceEvent {
            service: Arc::clone(self),
            source: validated.source,
            revision,
            paired_at,
            envelope,
            deadline,
        })
    }

    pub(crate) fn channel_keys(&self, peer: DeviceId) -> Option<[u8; 64]> {
        self.db
            .lock()
            .channel_keys(&peer.to_string())
            .ok()
            .flatten()
    }

    pub(super) fn send_revision(&self, plugin: &PluginId) -> Result<i64, SynraError> {
        let authority = self
            .db
            .lock()
            .plugin_authority(plugin.as_str())
            .map_err(policy::storage)?;
        authority
            .filter(|a| a.trusted && a.enabled)
            .map(|a| a.revision)
            .ok_or_else(changed)
    }
}

impl DeviceEvent {
    pub(crate) fn pull_version(&self) -> &str {
        &self.source.version
    }

    pub(crate) fn pull_request(&mut self) -> Result<&Envelope, SynraError> {
        self.envelope.ttl_ms =
            Some(u32::try_from(self.time_left()?.as_millis()).unwrap_or(u32::MAX));
        Ok(&self.envelope)
    }

    pub(crate) fn channel_keys(&self) -> Option<[u8; 64]> {
        self.service.channel_keys(self.target())
    }

    /// The host-generated transport request ID.
    #[must_use]
    pub const fn request_id(&self) -> synra_protocol::RequestId {
        self.envelope.request_id
    }

    /// Trace shared with the action or event that triggered this send.
    #[must_use]
    pub const fn trace_id(&self) -> synra_protocol::TraceId {
        self.envelope.trace_id
    }

    /// The emitting plugin, derived from the running execution.
    #[must_use]
    pub fn plugin(&self) -> &PluginId {
        &self.source.plugin
    }

    /// The exact target selected by the guest.
    #[must_use]
    pub const fn target(&self) -> DeviceId {
        self.envelope.target
    }

    /// Check the queue deadline and live authority before opening a connection.
    /// Call this from the sender worker, outside the guest runtime lock.
    ///
    /// # Errors
    /// Fails after expiry, shutdown, reload, unpairing or loss of send authority.
    pub fn time_left(&self) -> Result<Duration, SynraError> {
        let service = &self.service;
        let plugins = {
            let state = service.state.lock();
            if state.stopping || state.runtime != Some(self.source.runtime) {
                return Err(changed());
            }
            state.plugins.upgrade().ok_or_else(changed)?
        };
        if !plugins.lock().event_execution_current(&self.source)
            || service.send_revision(&self.source.plugin)? != self.revision
            || service.pairing(self.target())? != self.paired_at
        {
            return Err(changed());
        }
        remaining(self.deadline)
    }

    /// Send once and verify the peer's queue receipt. This cannot confirm a business result.
    ///
    /// # Errors
    /// Rejects stale authority, wrong connections, malformed receipts and remote refusals.
    pub fn send(mut self, link: &mut PeerLink) -> Result<(), SynraError> {
        if link.peer() != self.target() || link.local() != self.envelope.from {
            return Err(changed());
        }
        let left = self.time_left()?;
        self.envelope.ttl_ms = Some(u32::try_from(left.as_millis()).unwrap_or(u32::MAX));
        link.set_write_timeout(Some(left));
        link.send(&self.envelope)
            .map_err(|error| transport(&error))?;
        link.set_read_timeout(Some(remaining(self.deadline)?));
        let answer = link.receive().map_err(|error| transport(&error))?;
        remaining(self.deadline)?;
        receipt(&self.envelope, &answer)
    }
}

fn receipt(request: &Envelope, answer: &Envelope) -> Result<(), SynraError> {
    if answer.event.as_str() != REMOTE_RECEIPT_EVENT
        || answer.reply_to != Some(request.request_id)
        || answer.trace_id != request.trace_id
        || answer.from != request.target
        || answer.target != request.from
    {
        return Err(refusal(
            ErrorCode::ProtocolViolation,
            "unexpected admission receipt",
            "receiptMismatch",
        ));
    }
    match serde_json::from_str(answer.payload_str().unwrap_or("")).map_err(policy::invalid)? {
        RemoteAdmission::Accepted => Ok(()),
        RemoteAdmission::Refused { error } => Err(error),
    }
}

pub(super) fn remaining(deadline: Instant) -> Result<Duration, SynraError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| left.as_millis() > 0)
        .ok_or_else(|| refusal(ErrorCode::Timeout, "event expired", "eventExpired"))
}

fn changed() -> SynraError {
    refusal(
        ErrorCode::CapabilityDenied,
        "event authority changed",
        "authorityChanged",
    )
}

fn transport(error: &crate::LinkError) -> SynraError {
    let code = if matches!(error, crate::LinkError::TimedOut) {
        ErrorCode::Timeout
    } else {
        ErrorCode::TransportNotOpen
    };
    refusal(code, "event exchange failed", "transport")
}

#[cfg(test)]
mod tests;
