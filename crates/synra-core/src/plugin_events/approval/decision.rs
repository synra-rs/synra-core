//! Validate a ticket before opening a local preview and again at final consent.
use super::{
    ACTION_COMPLETED, ActionApproval, ActionOutcome, DeviceId, Duration, EVENT_TTL, EventName,
    Instant, Origin, Pending, RequestId, ReviewAction, SynraError, policy, stale,
};

impl ActionApproval {
    /// Take the single authenticated response channel of a file request.
    /// Plain device events and other platform actions carry no such channel.
    pub const fn take_file_reply(&mut self) -> Option<crate::PeerLink> {
        self.reply.take()
    }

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
        self.finish(
            approved,
            |action| {
                if execute(action) {
                    ActionOutcome::Completed
                } else {
                    ActionOutcome::Failed
                }
            },
            None,
        )
    }

    /// Run the two-stage clipboard adapter under the same ticket checks.
    /// A successful write remains observable even if the paste step fails.
    /// # Errors
    /// Rejects other actions, changed authority or a stale instance.
    pub fn resolve_paste(
        self,
        execute: impl FnOnce() -> ActionOutcome,
    ) -> Result<ActionOutcome, SynraError> {
        if self.recipient.action != ReviewAction::WriteClipboard {
            return Err(stale());
        }
        self.finish(
            true,
            |_| match execute() {
                outcome @ (ActionOutcome::PasteSent | ActionOutcome::ClipboardOnly) => outcome,
                _ => ActionOutcome::Failed,
            },
            None,
        )
    }

    /// Deliver only the exact, locally approved text to the requesting instance.
    /// # Errors
    /// Rejects other actions, missing authority and oversized or empty selections.
    pub fn share_selection(self, text: &str) -> Result<ActionOutcome, SynraError> {
        if self.recipient.action != ReviewAction::ReadSelection
            || text.is_empty()
            || text.len() > 1024
        {
            return Err(stale());
        }
        self.finish(true, |_| ActionOutcome::Completed, Some(text))
    }

    /// Recheck authority before consulting the local selection provider.
    /// # Errors
    /// Rejects expired tickets, other actions, changed pairing, grants or instance.
    pub fn check_selection(&self) -> Result<(), SynraError> {
        if self.recipient.action != ReviewAction::ReadSelection || self.remaining().is_zero() {
            return Err(stale());
        }
        self.check()
    }

    fn check(&self) -> Result<(), SynraError> {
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
        self.recipient.authorize(&grants)
    }

    fn finish(
        self,
        approved: bool,
        execute: impl FnOnce(ReviewAction) -> ActionOutcome,
        selection: Option<&str>,
    ) -> Result<ActionOutcome, SynraError> {
        self.check()?;
        let service = &self.service;
        let result = if self.remaining().is_zero() {
            ActionOutcome::Expired
        } else if !approved {
            ActionOutcome::Declined
        } else if self.recipient.action == ReviewAction::ReadSelection && selection.is_none() {
            ActionOutcome::Failed
        } else {
            execute(self.recipient.action)
        };
        let action = self.recipient.action.capability();
        let payload = if let (ActionOutcome::Completed, Some(text)) = (result, selection) {
            serde_json::json!({"action": action, "status": result, "text": text})
        } else {
            serde_json::json!({"action": action, "status": result})
        };
        let queued = service.enqueue(Pending {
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
        if selection.is_some() {
            queued?;
        }
        Ok(result)
    }
}
