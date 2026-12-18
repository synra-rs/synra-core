//! One remote event may ask the host to review one clipboard write.
//! The human decision outlives the Wasm call, never the execution's authority.

use super::{EVENT_TTL, EventService, Origin, Pending, context, policy, refusal};
use crate::dispatch::PluginSet;
use std::{
    cell::RefCell,
    sync::Arc,
    time::{Duration, Instant},
};
use synra_capability::CapabilitySet;
use synra_protocol::{
    DeviceId, ErrorCode, PluginId, RequestId, SynraError, TraceId, event::EventName,
};

#[cfg(test)]
mod tests;

/// Private lifecycle callback for a clipboard approval. Never accepted from the wire.
pub const CLIPBOARD_COMPLETED: &str = "_synra.clipboard.completed";

struct Remote {
    source: Arc<context::Execution>,
    peer: DeviceId,
    paired_at: i64,
    event: EventName,
    trace: TraceId,
    deadline: Instant,
}

thread_local! {
    static REMOTE: RefCell<Option<Remote>> = const { RefCell::new(None) };
}

pub(super) struct Scope(Option<Remote>);

impl Drop for Scope {
    fn drop(&mut self) {
        REMOTE.with(|slot| slot.replace(self.0.take()));
    }
}

pub(super) fn enter(pending: &Pending, target: &Arc<context::Execution>) -> Scope {
    let remote = match &pending.source {
        Origin::Remote {
            plugin,
            peer,
            paired_at,
            runtime,
        } if target.plugin == *plugin && target.runtime == *runtime && pending.from == *peer => {
            Some(Remote {
                source: Arc::clone(target),
                peer: *peer,
                paired_at: *paired_at,
                event: pending.event.clone(),
                trace: pending.trace,
                deadline: pending.deadline,
            })
        }
        _ => None,
    };
    Scope(REMOTE.with(|slot| slot.replace(remote)))
}

fn stale() -> SynraError {
    refusal(
        ErrorCode::CapabilityDenied,
        "clipboard request is no longer valid",
        "staleClipboard",
    )
}

fn take_remote(plugin: &PluginId) -> Result<Remote, SynraError> {
    let active = context::current().ok_or_else(stale)?;
    REMOTE
        .with(|slot| slot.take())
        .filter(|remote| {
            remote.deadline > Instant::now()
                && remote.source.plugin == *plugin
                && Arc::ptr_eq(&remote.source, &active)
        })
        .ok_or_else(stale)
}

pub(super) struct Recipient {
    pub(super) source: Arc<context::Execution>,
    peer: DeviceId,
    paired_at: i64,
    revision: i64,
    event: EventName,
}

impl Recipient {
    pub(super) fn authorize(&self, grants: &CapabilitySet) -> Result<(), SynraError> {
        policy::require(grants, "platform:write-clipboard")?;
        policy::require(grants, &format!("event:subscribe:{}", self.event.as_str()))
    }

    pub(super) fn check(&self, service: &EventService, set: &PluginSet) -> Result<(), SynraError> {
        if !set.event_execution_current(&self.source)
            || service.send_revision(&self.source.plugin)? != self.revision
            || service.pairing(self.peer)? != self.paired_at
        {
            return Err(stale());
        }
        Ok(())
    }
}

/// Single-use permission to ask the local operator. Contains no clipboard text.
pub struct ClipboardApproval {
    service: Arc<EventService>,
    recipient: Recipient,
    ticket: RequestId,
    trace: TraceId,
    deadline: Instant,
    cause: context::Cause,
}

/// The result reported to the originating plugin. No text or native errors are returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ClipboardOutcome {
    /// The local clipboard adapter confirmed the write.
    Written,
    /// The user declined.
    Declined,
    /// No decision arrived in time.
    Expired,
    /// The platform refused the write.
    Failed,
}

impl EventService {
    /// Capture a direct incoming event's pairing and execution before leaving Wasm.
    /// # Errors
    /// Rejects local calls, cross-plugin relays, repeated attempts and revoked authority.
    pub fn prepare_clipboard(
        self: &Arc<Self>,
        plugin: &PluginId,
    ) -> Result<ClipboardApproval, SynraError> {
        let remote = take_remote(plugin)?;
        if self.state.lock().runtime != Some(remote.source.runtime)
            || self.pairing(remote.peer)? != remote.paired_at
        {
            return Err(stale());
        }
        let cause = context::cause(remote.source.runtime)
            .next()
            .ok_or_else(stale)?;
        let recipient = Recipient {
            source: remote.source,
            peer: remote.peer,
            paired_at: remote.paired_at,
            revision: self.send_revision(plugin)?,
            event: remote.event,
        };
        let (_, grants) = self.policy(&recipient.source)?;
        recipient.authorize(&grants)?;
        Ok(ClipboardApproval {
            service: Arc::clone(self),
            recipient,
            ticket: RequestId::new(),
            trace: remote.trace,
            deadline: Instant::now() + Duration::from_secs(30),
            cause,
        })
    }
}

impl ClipboardApproval {
    /// Local approval ID, also used for the private result callback.
    #[must_use]
    pub const fn id(&self) -> RequestId {
        self.ticket
    }

    /// Peer claimed by the incoming transport and checked against this pairing.
    #[must_use]
    pub const fn peer(&self) -> DeviceId {
        self.recipient.peer
    }

    /// Consent revision captured by the incoming handler.
    #[must_use]
    pub const fn revision(&self) -> i64 {
        self.recipient.revision
    }

    /// Remaining human review time.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Called outside the guest worker. A host must supply the exact reviewed text to the writer.
    /// Completion delivery is best effort. A full callback queue must never cause a second write.
    /// # Errors
    /// Refuses a changed runtime, removed pairing or revoked grant before calling the adapter.
    pub fn resolve(
        self,
        approved: bool,
        write: impl FnOnce() -> bool,
    ) -> Result<ClipboardOutcome, SynraError> {
        let service = &self.service;
        let plugins = {
            let state = service.state.lock();
            if state.stopping || state.runtime != Some(self.recipient.source.runtime) {
                return Err(stale());
            }
            state.plugins.upgrade().ok_or_else(stale)?
        };
        self.recipient.check(service, &plugins.lock())?;
        let (_, grants) = service.policy(&self.recipient.source)?;
        self.recipient.authorize(&grants)?;
        let result = if self.remaining().is_zero() {
            ClipboardOutcome::Expired
        } else if !approved {
            ClipboardOutcome::Declined
        } else if write() {
            ClipboardOutcome::Written
        } else {
            ClipboardOutcome::Failed
        };
        let payload = serde_json::json!({"status":result});
        let _ = service.enqueue(Pending {
            event: EventName::parse(CLIPBOARD_COMPLETED).map_err(policy::invalid)?,
            from: self.recipient.peer,
            source: Origin::Clipboard(self.recipient),
            request: self.ticket,
            trace: self.trace,
            bytes: payload.to_string().len(),
            payload,
            deadline: Instant::now() + EVENT_TTL,
            cause: self.cause,
        });
        Ok(result)
    }
}
