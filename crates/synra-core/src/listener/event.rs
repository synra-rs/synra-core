use crate::{
    PeerLink,
    plugin_events::{EventService, answer_remote_event},
};
use std::sync::Arc;
use synra_protocol::envelope::Envelope;

/// One plugin event on a connection whose Hello and envelope agree on the peer.
pub struct IncomingPluginEvent {
    pub(super) link: PeerLink,
    pub(super) envelope: Envelope,
}

impl IncomingPluginEvent {
    /// Answer one paired status request or acknowledge an admitted plugin event.
    ///
    /// # Errors
    /// Fails if a structured response cannot be encoded or sent.
    pub fn answer(mut self, service: &Arc<EventService>, now_ms: i64) -> Result<(), String> {
        if self.envelope.event.as_str() == super::pull::OPEN {
            return self.answer_pull(service);
        }
        if self.envelope.event.as_str() == synra_protocol::event::events::PLUGIN_STATUS_REQUEST {
            let reply = service.answer_status(&self.envelope, self.link.local(), now_ms)?;
            return self.link.send(&reply).map_err(|error| error.to_string());
        }
        let reply = answer_remote_event(
            Some(service),
            &self.envelope,
            &self.link.peer(),
            self.link.local(),
            now_ms,
        )
        .map_err(|error| error.to_string())?;
        self.link.send(&reply).map_err(|error| error.to_string())
    }
}
