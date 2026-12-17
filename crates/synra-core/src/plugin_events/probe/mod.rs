//! Asynchronous, caller-private checks for the same package on one paired peer.
mod authority;
mod exchange;

use super::{EVENT_TTL, EventService, context, policy, refusal};
use crate::messaging::plugin_status_request;
use std::{sync::Arc, time::Instant};
use synra_protocol::{
    DeviceId, ErrorCode, PluginId, RequestId, SynraError, envelope::Envelope, session::PluginQuery,
};

/// A private lifecycle reply to a guest's own request. Never a wire event or a broadcast.
pub const STATUS_CHECKED: &str = "_synra.plugin.status.checked";

/// One bounded check. Send on a dedicated worker after releasing the guest's execution lock.
pub struct PluginProbe {
    service: Arc<EventService>,
    recipient: Recipient,
    request: Envelope,
    query: PluginQuery,
    deadline: Instant,
    cause: context::Cause,
}

// Keep only the most recent choice per loaded generation. A changed selection
// supersedes an in-flight answer, even if the new target is unreachable.
pub(crate) struct Current {
    id: RequestId,
    missing: Option<(Binding, Instant)>,
}

#[derive(Clone, Copy)]
struct Binding {
    peer: DeviceId,
    paired_at: i64,
    revision: i64,
}

pub(super) struct Recipient {
    pub(super) source: Arc<context::Execution>,
    binding: Binding,
    ticket: RequestId,
    missing: bool,
}

impl EventService {
    pub(crate) fn answer_status(
        &self,
        request: &Envelope,
        local: DeviceId,
        now_ms: i64,
    ) -> Result<Envelope, String> {
        // No write to the socket until SQLite has been released.
        crate::plugin_sync::answer_plugin_status(&self.db.lock(), request, local, now_ms)
            .map_err(|e| e.to_string())
    }

    /// Bind a request to the current guest, one declared permission and one live pairing.
    /// Only the peer needs to hold the optional permission.
    ///
    /// # Errors
    /// Rejects stale executions, invalid permissions, exhausted causal limits and lost authority.
    pub fn prepare_probe(
        self: &Arc<Self>,
        plugin: &PluginId,
        peer: DeviceId,
        capability: Option<&str>,
        now_ms: i64,
    ) -> Result<PluginProbe, SynraError> {
        let source = context::current()
            .filter(|source| &source.plugin == plugin)
            .ok_or_else(authority::stale)?;
        *source.probe.lock() = None;
        let binding = Binding {
            peer,
            revision: self.send_revision(plugin)?,
            paired_at: self.pairing(peer)?,
        };
        let (policy, grants) = self.policy(&source)?;
        binding.authorize(&grants)?;
        if let Some(cap) = capability
            && (cap.contains('*') || !policy.declared.iter().any(|item| item == cap))
        {
            return Err(policy::invalid(
                "expected one exact permission declared by this plugin",
            ));
        }
        let cause = context::cause(source.runtime).next().ok_or_else(|| {
            refusal(
                ErrorCode::RateLimited,
                "status chain budget exhausted",
                "chainLimit",
            )
        })?;
        let query = PluginQuery {
            plugin_id: plugin.clone(),
            capability: capability.map(str::to_owned),
        };
        let trace = synra_observe::trace_scope::current().unwrap_or_default();
        let request = plugin_status_request(&query, self.local_id()?, peer, trace, now_ms)
            .map_err(policy::invalid)?;
        let ticket = request.request_id;
        *source.probe.lock() = Some(Current {
            id: ticket,
            missing: None,
        });
        Ok(PluginProbe {
            service: Arc::clone(self),
            recipient: Recipient {
                source,
                binding,
                ticket,
                missing: false,
            },
            query,
            request,
            cause,
            deadline: Instant::now() + EVENT_TTL,
        })
    }
}
