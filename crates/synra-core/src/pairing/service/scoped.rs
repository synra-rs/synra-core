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
    // Mark a replacement before publishing the prompt to any observer.
    pub(crate) fn receive_verified(
        &self,
        code: synra_protocol::pairing::PairCode,
        peer: synra_protocol::DeviceId,
        name: String,
        platform: synra_protocol::session::PlatformKind,
        replacing: Option<i64>,
    ) -> Result<Ask, Refused> {
        let mut desk = self.desk();
        let mut prompt = desk.receive(code, peer, name, platform, false, Instant::now())?;
        if let super::super::model::State::Asked { ask, .. } = &mut desk.state {
            ask.replacing = replacing;
            prompt.replacing = replacing;
        }
        drop(desk);
        self.bump();
        Ok(prompt)
    }

    // The initial offer is reserved while dialing. Display only the code
    // computed by both sides from the completed Noise transcript.
    pub(crate) fn confirm_code(
        &self,
        id: RequestId,
        code: synra_protocol::pairing::PairCode,
    ) -> bool {
        let mut desk = self.desk();
        let super::super::model::State::Waiting { offer, .. } = &mut desk.state else {
            return false;
        };
        if offer.id != id {
            return false;
        }
        offer.code = code;
        desk.verified = Some(id);
        drop(desk);
        self.bump();
        true
    }

    /// Read both directions under the same lock.
    #[must_use]
    pub fn pending(&self) -> Option<Pending> {
        let desk = self.desk();
        desk.ask().cloned().map(Pending::Incoming).or_else(|| {
            desk.offer()
                .filter(|o| desk.verified == Some(o.id))
                .cloned()
                .map(Pending::Outgoing)
        })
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
        self.decision_at(id, Instant::now())
    }

    fn decision_at(&self, id: RequestId, now: Instant) -> Option<Decision> {
        let mut desk = self.desk();
        if desk.current != Some(id) {
            return Some(Decision::Cancelled);
        }
        // The offer already had a deadline before the TCP handshake started.
        if desk.expire(now) {
            drop(desk);
            self.bump();
            return Some(Decision::TimedOut);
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
    fn the_socket_expires_the_original_offer_once_even_after_a_slow_handshake() {
        let service = Service::new();
        let now = Instant::now();
        let offer = service
            .desk()
            .begin(DeviceId::new(), "peer", PlatformKind::Desktop, false, now)
            .unwrap();
        let revision = service.revision.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            service.decision_at(offer.id, now + crate::pairing::PAIR_REQUEST_TTL),
            Some(Decision::TimedOut)
        );
        assert!(service.pending().is_none());
        assert!(service.finish_offer(offer.id, true).is_err());
        assert_eq!(service.decision_for(offer.id), Some(Decision::TimedOut));
        assert_eq!(
            service.revision.load(std::sync::atomic::Ordering::SeqCst),
            revision + 1
        );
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
        assert!(service.pending().is_none());
        assert!(!service.confirm_code(first.id, next.code));
        assert!(service.confirm_code(next.id, next.code));
        assert_eq!(service.pending(), Some(Pending::Outgoing(next)));
    }
}
