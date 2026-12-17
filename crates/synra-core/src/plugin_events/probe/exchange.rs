//! Keep transport details and the full installation record out of the guest interface.
use super::super::{EVENT_TTL, Origin, Pending, outbound::remaining};
use super::{PluginProbe, STATUS_CHECKED, policy};
use crate::{LinkError, PeerLink, SessionError, plugin_sync::exchange_status};
use serde_json::json;
use std::time::{Duration, Instant};
use synra_protocol::{
    DeviceId, ErrorCode, RequestId, SynraError, event::EventName, session::PluginSetup,
};

impl PluginProbe {
    /// The opaque handle returned to this caller.
    #[must_use]
    pub const fn request_id(&self) -> RequestId {
        self.request.request_id
    }

    /// The only endpoint this query can address.
    #[must_use]
    pub const fn target(&self) -> DeviceId {
        self.request.target
    }

    /// Check freshness on a worker, outside a guest call, before dialing.
    ///
    /// # Errors
    /// Rejects stale requests and expired work.
    pub fn time_left(&self) -> Result<Duration, SynraError> {
        self.recipient.validate(&self.service)?;
        remaining(self.deadline)
    }

    /// Send on the bound connection and queue a private reply, including classified failures.
    /// The guest receives neither the network error text nor a peer's version or digest.
    ///
    /// # Errors
    /// A superseded caller, invalidated pairing, stopped worker or full callback queue drops the result.
    pub fn finish(mut self, connection: Result<PeerLink, ErrorCode>) -> Result<(), SynraError> {
        let outcome = connection.and_then(|mut link| {
            self.time_left().map_err(|e| e.code)?;
            exchange_status(&mut link, &self.query, &self.request, self.deadline)
                .map(|reply| reply.installation.map(|entry| entry.setup))
                .map_err(|error| classify(&error))
        });
        self.recipient.validate(&self.service)?;
        self.recipient.missing = matches!(outcome, Ok(None));
        let payload = project(outcome);
        self.service.enqueue(Pending {
            event: EventName::parse(STATUS_CHECKED).map_err(policy::invalid)?,
            source: Origin::Probe(self.recipient),
            from: self.request.target,
            request: self.request.request_id,
            trace: self.request.trace_id,
            bytes: payload.to_string().len(),
            payload,
            deadline: Instant::now() + EVENT_TTL,
            cause: self.cause,
        })
    }
}

const fn classify(error: &SessionError) -> ErrorCode {
    match error {
        SessionError::TimedOut | SessionError::Link(LinkError::TimedOut) => ErrorCode::Timeout,
        SessionError::Link(_) => ErrorCode::TransportNotOpen,
        _ => ErrorCode::ProtocolViolation,
    }
}

fn project(result: Result<Option<PluginSetup>, ErrorCode>) -> serde_json::Value {
    match result {
        Ok(None) => json!({"status": "missing"}),
        Ok(Some(status)) => json!({"status": status}),
        Err(code) => json!({"error": code.as_str()}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_transport_and_invalid_responses_have_no_installation_status() {
        for code in [
            classify(&SessionError::Link(LinkError::TimedOut)),
            ErrorCode::ProtocolViolation,
            ErrorCode::TransportNotOpen,
        ] {
            assert_eq!(project(Err(code)), json!({"error":code.as_str()}));
        }
        assert_eq!(classify(&SessionError::TimedOut), ErrorCode::Timeout);
        assert_eq!(project(Ok(None)), json!({"status":"missing"}));
    }
}
