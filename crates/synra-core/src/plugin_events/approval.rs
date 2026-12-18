//! One remote event may ask the host to review one platform action.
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

/// Private lifecycle callback for an approved action. Never accepted from the wire.
pub const ACTION_COMPLETED: &str = "_synra.action.completed";

#[derive(Clone)]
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
        "action request is no longer valid",
        "staleAction",
    )
}

fn take_remote(plugin: &PluginId) -> Result<Remote, SynraError> {
    current_remote(true)
        .filter(|remote| remote.source.plugin == *plugin)
        .ok_or_else(stale)
}

fn current_remote(consume: bool) -> Option<Remote> {
    let active = context::current()?;
    REMOTE
        .with(|slot| {
            if consume {
                slot.take()
            } else {
                slot.borrow().clone()
            }
        })
        .filter(|remote| remote.deadline > Instant::now() && Arc::ptr_eq(&remote.source, &active))
}

/// Restricted operations that need a separate local decision for every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewAction {
    /// Replace the local clipboard with the reviewed text.
    WriteClipboard,
    /// Dispatch the reviewed web address to the system browser.
    OpenUrl,
    /// Launch a locally registered application by opaque ID only.
    OpenApplication,
    /// Deliver a fixed shortcut to a locally reviewed foreground target.
    SimulateKeys,
}

impl ReviewAction {
    /// Exact receiving grant. One action never implies another.
    #[must_use]
    pub const fn capability(self) -> &'static str {
        match self {
            Self::WriteClipboard => "platform:write-clipboard",
            Self::OpenUrl => "platform:open-url",
            Self::OpenApplication => "platform:open-path",
            Self::SimulateKeys => "platform:simulate-keys",
        }
    }
}

pub(super) struct Recipient {
    action: ReviewAction,
    pub(super) source: Arc<context::Execution>,
    peer: DeviceId,
    paired_at: i64,
    revision: i64,
    event: EventName,
}

impl Recipient {
    pub(super) fn authorize(&self, grants: &CapabilitySet) -> Result<(), SynraError> {
        policy::require(grants, self.action.capability())?;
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

/// Single-use permission to ask the local operator. Contains no user content.
pub struct ActionApproval {
    service: Arc<EventService>,
    recipient: Recipient,
    ticket: RequestId,
    trace: TraceId,
    deadline: Instant,
    cause: context::Cause,
}

/// The result reported to the originating plugin. No user content or native errors are returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ActionOutcome {
    /// The local adapter accepted the action. This cannot attest to remote page loads.
    Completed,
    /// The user declined.
    Declined,
    /// No decision arrived in time.
    Expired,
    /// The platform refused the operation.
    Failed,
}

impl EventService {
    /// The ungated platform capability query may expose application names only to
    /// a directly addressed handler with fresh consent. Reading never spends its ticket.
    #[must_use]
    pub fn can_list_applications(&self) -> bool {
        current_remote(false).is_some_and(|remote| {
            self.recipient(remote, ReviewAction::OpenApplication)
                .is_ok()
        })
    }

    fn recipient(&self, remote: Remote, action: ReviewAction) -> Result<Recipient, SynraError> {
        if self.state.lock().runtime != Some(remote.source.runtime)
            || self.pairing(remote.peer)? != remote.paired_at
        {
            return Err(stale());
        }
        let recipient = Recipient {
            action,
            revision: self.send_revision(&remote.source.plugin)?,
            source: remote.source,
            peer: remote.peer,
            paired_at: remote.paired_at,
            event: remote.event,
        };
        let (_, grants) = self.policy(&recipient.source)?;
        recipient.authorize(&grants)?;
        Ok(recipient)
    }

    /// Capture a direct incoming event's pairing and execution before leaving Wasm.
    /// # Errors
    /// Rejects local calls, cross-plugin relays, repeated attempts and revoked authority.
    pub fn prepare_action(
        self: &Arc<Self>,
        plugin: &PluginId,
        action: ReviewAction,
    ) -> Result<ActionApproval, SynraError> {
        let remote = take_remote(plugin)?;
        let cause = context::cause(remote.source.runtime)
            .next()
            .ok_or_else(stale)?;
        let trace = remote.trace;
        let recipient = self.recipient(remote, action)?;
        Ok(ActionApproval {
            service: Arc::clone(self),
            recipient,
            ticket: RequestId::new(),
            trace,
            deadline: Instant::now() + Duration::from_secs(30),
            cause,
        })
    }
}

impl ActionApproval {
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

    /// Called outside the guest worker. A host must supply the exact reviewed value to the corresponding adapter.
    /// Completion delivery is best effort. A full callback queue must never repeat an action.
    /// # Errors
    /// Refuses a changed runtime, removed pairing or revoked grant before calling the adapter.
    pub fn resolve(
        self,
        approved: bool,
        execute: impl FnOnce(ReviewAction) -> bool,
    ) -> Result<ActionOutcome, SynraError> {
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
            ActionOutcome::Expired
        } else if !approved {
            ActionOutcome::Declined
        } else if execute(self.recipient.action) {
            ActionOutcome::Completed
        } else {
            ActionOutcome::Failed
        };
        let payload =
            serde_json::json!({"action": self.recipient.action.capability(),"status":result});
        let _ = service.enqueue(Pending {
            event: EventName::parse(ACTION_COMPLETED).map_err(policy::invalid)?,
            from: self.recipient.peer,
            source: Origin::Approval(self.recipient),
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
