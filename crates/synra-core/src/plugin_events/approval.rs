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

mod decision;
#[cfg(test)]
mod tests;

/// Private lifecycle callback for an approved action. Never accepted from the wire.
pub const ACTION_COMPLETED: &str = "_synra.action.completed";

#[derive(Clone)]
struct Remote {
    reply: Option<super::remote::FileReply>,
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
            reply,
            plugin,
            peer,
            paired_at,
            runtime,
        } if target.plugin == *plugin && target.runtime == *runtime && pending.from == *peer => {
            Some(Remote {
                reply: reply.clone(),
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
    /// Share a locally previewed selection once with the requesting instance.
    ReadSelection,
    /// Queue the single selected file for the directly requesting peer.
    SendSelection,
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
            Self::ReadSelection => "platform:read-selection",
            Self::SendSelection => "file:transfer:selection",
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
        if self.action == ReviewAction::SendSelection {
            policy::require(grants, "file:transfer:send")?;
            policy::require(grants, "device:list")?;
        }
        if matches!(
            self.action,
            ReviewAction::ReadSelection | ReviewAction::SendSelection
        ) {
            policy::require(grants, &format!("device:send:{}", self.peer))?;
        }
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
    reply: Option<crate::PeerLink>,
    service: Arc<EventService>,
    recipient: Recipient,
    ticket: RequestId,
    trace: TraceId,
    deadline: Instant,
    cause: context::Cause,
}

/// Status reported to the originating plugin. Only an approved selection may include text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ActionOutcome {
    /// The local adapter accepted the action. This cannot attest to remote page loads.
    Completed,
    /// The clipboard was written and the paste keystroke was dispatched.
    PasteSent,
    /// The clipboard was written, but paste could not be confirmed.
    ClipboardOnly,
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
        let reply = if action == ReviewAction::SendSelection {
            let socket = remote
                .reply
                .as_ref()
                .filter(|r| r.version == remote.source.version)
                .ok_or_else(stale)?;
            Some(socket.link.lock().take().ok_or_else(stale)?)
        } else {
            if remote.reply.is_some() {
                return Err(stale());
            }
            None
        };
        let trace = remote.trace;
        let recipient = self.recipient(remote, action)?;
        Ok(ActionApproval {
            reply,
            service: Arc::clone(self),
            recipient,
            ticket: RequestId::new(),
            trace,
            deadline: Instant::now() + Duration::from_secs(30),
            cause,
        })
    }
}
