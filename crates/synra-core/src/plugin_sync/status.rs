//! One plugin, one paired device, one correlated answer.

use std::time::Instant;

use synra_protocol::envelope::Envelope;
use synra_protocol::event::events::{PLUGIN_STATUS_REQUEST, PLUGIN_STATUS_RESPONSE};
use synra_protocol::ids::{DeviceId, TraceId};
use synra_protocol::session::{PluginInstallation, PluginQuery, PluginSetup, PluginSummary};
use synra_store::SynraDb;

use crate::SessionError;
use crate::link::{Inbound, LinkError, PeerLink};
use crate::messaging::{plugin_status_request, plugin_status_response};

/// A failed probe never implies that a package is missing.
#[derive(Debug, thiserror::Error)]
pub enum StatusError {
    /// An unpaired or blocked peer cannot query installations.
    #[error("plugin status requires a paired peer")]
    Unpaired,
    /// A question must specify exactly one valid plugin.
    #[error("invalid plugin status request")]
    Invalid,
    /// SQLite could not answer.
    #[error(transparent)]
    Store(#[from] synra_store::DbError),
    /// The response could not be encoded.
    #[error(transparent)]
    Message(#[from] crate::messaging::MessageError),
}

/// Read the active version and one optional exact grant. This is not a runtime authorization.
///
/// # Errors
/// Reports a malformed capability or an unreadable store.
pub fn local_status(db: &SynraDb, query: &PluginQuery) -> Result<PluginSummary, StatusError> {
    if let Some(cap) = &query.capability
        && (cap.contains('*') || synra_capability::Capability::parse(cap).is_err())
    {
        return Err(StatusError::Invalid);
    }
    let installation = db
        .installation_status(query.plugin_id.as_str(), query.capability.as_deref())?
        .map(|row| PluginInstallation {
            version: row.version,
            digest: row.digest,
            setup: if !row.trusted {
                PluginSetup::AwaitingConsent
            } else if !row.enabled {
                PluginSetup::Disabled
            } else if !row.allowed {
                PluginSetup::PermissionRequired
            } else {
                PluginSetup::Enabled
            },
        });
    Ok(PluginSummary {
        plugin_id: query.plugin_id.clone(),
        installation,
    })
}

/// Only a paired sender can ask the listener about a package.
///
/// # Errors
/// Returns an error for a malformed request, failed authorization or store/encoding failure.
pub fn answer_plugin_status(
    db: &SynraDb,
    request: &Envelope,
    from: DeviceId,
    now_ms: i64,
) -> Result<Envelope, StatusError> {
    if request.event.as_str() != PLUGIN_STATUS_REQUEST
        || request.target != from
        || request.reply_to.is_some()
    {
        return Err(StatusError::Invalid);
    }
    if !db.is_paired_with(&request.from.to_string())? {
        return Err(StatusError::Unpaired);
    }
    let query = serde_json::from_str(request.payload_str().ok_or(StatusError::Invalid)?)
        .map_err(|_| StatusError::Invalid)?;
    let summary = local_status(db, &query)?;
    Ok(plugin_status_response(request, from, &summary, now_ms)?)
}

fn invalid(why: impl Into<String>) -> SessionError {
    SessionError::Payload {
        message: "plugin status",
        why: why.into(),
    }
}

fn decode(
    request: &Envelope,
    reply: &Envelope,
    query: &PluginQuery,
) -> Result<PluginSummary, SessionError> {
    if reply.event.as_str() != PLUGIN_STATUS_RESPONSE
        || reply.reply_to != Some(request.request_id)
        || reply.trace_id != request.trace_id
        || reply.from != request.target
        || reply.target != request.from
    {
        return Err(invalid("unrelated response"));
    }
    let payload = reply
        .payload_str()
        .ok_or_else(|| invalid("missing payload"))?;
    let status: PluginSummary =
        serde_json::from_str(payload).map_err(|error| invalid(error.to_string()))?;
    if status.plugin_id != query.plugin_id {
        return Err(invalid("unrelated plugin"));
    }
    if let Some(installation) = &status.installation
        && (installation.version.trim().is_empty()
            || installation
                .digest
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
            || (installation.setup == PluginSetup::PermissionRequired
                && query.capability.is_none()))
    {
        return Err(invalid("invalid installation"));
    }
    Ok(status)
}

/// Probe the bound peer on a dedicated link. Never consume a different request's reply.
///
/// # Errors
/// Reports transport, deadline, envelope and correlation failures.
pub fn ask_plugin_status(
    link: &mut PeerLink,
    query: &PluginQuery,
    now_ms: i64,
    deadline: Instant,
) -> Result<PluginSummary, SessionError> {
    let request = plugin_status_request(query, link.local(), link.peer(), TraceId::new(), now_ms)
        .map_err(|error| invalid(error.to_string()))?;
    exchange_status(link, query, &request, deadline)
}

pub(crate) fn exchange_status(
    link: &mut PeerLink,
    query: &PluginQuery,
    request: &Envelope,
    deadline: Instant,
) -> Result<PluginSummary, SessionError> {
    if link.local() != request.from || link.peer() != request.target {
        return Err(invalid("connection changed"));
    }
    let (read, write) = link.timeout_overrides();
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or(SessionError::Link(LinkError::TimedOut))
    };
    let result = (|| {
        link.set_write_timeout(Some(remaining()?));
        link.send(request)?;
        link.set_read_timeout(Some(remaining()?));
        let Inbound::Envelope(reply) = link.receive_inbound()? else {
            return Err(invalid("expected a status response"));
        };
        remaining()?;
        decode(request, &reply, query)
    })();
    link.set_read_timeout(read);
    link.set_write_timeout(write);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use synra_protocol::ids::PluginId;

    #[test]
    fn replies_bind_the_request_trace_peer_and_package() {
        let query = PluginQuery {
            plugin_id: PluginId::parse("@acme/chat").expect("id"),
            capability: None,
        };
        let peer = DeviceId::new();
        let request =
            plugin_status_request(&query, DeviceId::new(), peer, TraceId::new(), 1).expect("query");
        let summary = PluginSummary {
            plugin_id: query.plugin_id.clone(),
            installation: None,
        };
        let response = plugin_status_response(&request, peer, &summary, 2).expect("reply");
        assert_eq!(decode(&request, &response, &query).expect("valid"), summary);
        let mut wrong = response.clone();
        wrong.trace_id = TraceId::new();
        assert!(decode(&request, &wrong, &query).is_err());
        let mut wrong = response.clone();
        wrong.reply_to = None;
        assert!(decode(&request, &wrong, &query).is_err());
        let mut wrong = response.clone();
        wrong.from = DeviceId::new();
        assert!(decode(&request, &wrong, &query).is_err());
        let mut other = query;
        other.plugin_id = PluginId::parse("@acme/other").expect("id");
        assert!(decode(&request, &response, &other).is_err());
    }
}
