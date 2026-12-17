//! Tie a window action and the socket waiting for it to the same attempt.
use std::time::Instant;
use synra_protocol::RequestId;

use super::{Ask, Decision, Desk, Offer, Outcome, Phase, Refused, Service};

/// One consistent snapshot of the active prompt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Pending {
    /// This device initiated pairing.
    Outgoing(Offer),
    /// The peer initiated pairing.
    Incoming(Ask),
}

impl Pending {
    /// Local identity used to reject stale callbacks.
    #[must_use]
    pub const fn id(&self) -> RequestId {
        match self {
            Self::Incoming(ask) => ask.id,
            Self::Outgoing(offer) => offer.id,
        }
    }
}

impl Service {
    /// Read both directions under the same lock.
    #[must_use]
    pub fn pending(&self) -> Option<Pending> {
        let desk = self.desk();
        desk.ask()
            .cloned()
            .map(Pending::Incoming)
            .or_else(|| desk.offer().cloned().map(Pending::Outgoing))
    }

    /// Apply an answer to the exact prompt the user saw.
    ///
    /// # Errors
    /// Refuses expired, replaced, outgoing or already settled prompts.
    pub fn respond_to(&self, id: RequestId, accept: bool) -> Result<Outcome, Refused> {
        self.change_current(id, if accept { Desk::accept } else { Desk::refuse })
    }

    /// Withdraw the outgoing offer that produced the cancel button.
    ///
    /// # Errors
    /// Refuses a different or already settled attempt.
    pub fn cancel_offer(&self, id: RequestId) -> Result<Outcome, Refused> {
        self.change_current(id, Desk::cancel)
    }

    pub(crate) fn withdraw_ask(&self, id: RequestId) -> Result<Outcome, Refused> {
        self.change_current(id, Desk::withdrawn)
    }

    pub(crate) fn finish_offer(&self, id: RequestId, accepted: bool) -> Result<Outcome, Refused> {
        self.change_current(id, |desk| desk.answered(accepted))
    }

    fn change_current(
        &self,
        id: RequestId,
        change: impl FnOnce(&mut Desk) -> Result<Outcome, Refused>,
    ) -> Result<Outcome, Refused> {
        let mut desk = self.desk();
        if desk.current != Some(id) {
            return Err(Refused::NothingToAnswer);
        }
        let expired = desk.expire(Instant::now());
        let result = if expired {
            Err(Refused::NothingToAnswer)
        } else {
            change(&mut desk)
        };
        drop(desk);
        if result.is_ok() || expired {
            self.bump();
        }
        result
    }

    // A late socket may only observe its own decision, even when the new peer
    // presents exactly the same name, device ID and code.
    pub(crate) fn decision_for(&self, id: RequestId) -> Option<Decision> {
        let desk = self.desk();
        if desk.current != Some(id) {
            return Some(Decision::Cancelled);
        }
        match desk.phase() {
            Phase::Waiting | Phase::Asked => None,
            _ => Some(self.decision_of(&desk)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synra_protocol::{DeviceId, pairing::PairCode, session::PlatformKind};

    #[test]
    fn repeated_peer_and_code_do_not_reuse_decisions() {
        let service = Service::new();
        let peer = DeviceId::new();
        let code = PairCode::generate();
        let receive = || {
            service
                .receive(code, peer, "phone", PlatformKind::Android, false)
                .unwrap()
        };
        let first = receive();
        service.respond_to(first.id, false).unwrap();
        let second = receive();
        assert_ne!(first.id, second.id);
        assert!(service.respond_to(first.id, true).is_err());
        assert!(service.withdraw_ask(first.id).is_err());
        assert!(service.cancel_offer(second.id).is_err());
        assert_eq!(service.decision_for(second.id), None);
        service.respond_to(second.id, true).unwrap();
        assert_eq!(service.decision_for(first.id), Some(Decision::Cancelled));
        assert_eq!(service.decision_for(second.id), Some(Decision::Accepted));
    }

    #[test]
    fn late_response_cannot_complete_the_next_outgoing_offer() {
        let service = Service::new();
        let begin = || {
            service
                .begin(DeviceId::new(), "peer", PlatformKind::Desktop, false)
                .unwrap()
        };
        let first = begin();
        service.cancel_offer(first.id).unwrap();
        let next = begin();
        assert!(service.finish_offer(first.id, true).is_err());
        assert!(service.cancel_offer(first.id).is_err());
        assert_eq!(service.pending(), Some(Pending::Outgoing(next)));
    }
}
