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
    /// Check local admission and send only the queue decision on this same connection.
    ///
    /// # Errors
    /// Fails if a structured response cannot be encoded or sent.
    pub fn answer(mut self, service: &Arc<EventService>, now_ms: i64) -> Result<(), String> {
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
