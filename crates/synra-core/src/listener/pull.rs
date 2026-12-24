//! One user action, one authenticated connection, one ordinary file.
//! No general listener can attach a response to an outstanding request.
use super::{
    IncomingPluginEvent, IncomingTransfer, attachment::proposal, interruptible::Interruptible,
};
use crate::{
    PeerLink, SharedHost,
    plugin_events::{DeviceEvent, EventService, remote::FileReply},
    supervisor::Cancellation,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use synra_protocol::{
    envelope::{Envelope, OutboundSpec},
    event::EventName,
    session::TransferMeta,
};
use synra_store::sqlite::now_ms;

pub(super) const OPEN: &str = "_synra.file.pull";

impl IncomingPluginEvent {
    pub(super) fn answer_pull(mut self, service: &Arc<EventService>) -> Result<(), String> {
        let peer = self.link.peer();
        if self.envelope.reply_to.is_some() || self.envelope.target != self.link.local() {
            return Err("invalid pull".into());
        }
        let keys = service.channel_keys(peer).ok_or("unverified pairing")?;
        self.link
            .authenticate(false, &keys)
            .ok_or("authentication failed")?;
        let payload = self.link.receive().map_err(|e| e.to_string())?;
        if payload.event.as_str() != OPEN
            || payload.request_id != self.envelope.request_id
            || payload.reply_to.is_some()
        {
            return Err("unbound file request".into());
        }
        let (version, request): (String, Envelope) =
            serde_json::from_str(payload.payload_str().ok_or("missing request")?)
                .map_err(|_| "invalid request")?;
        if version.len() > 64
            || request.request_id != self.envelope.request_id
            || request.target != self.link.local()
            || service.channel_keys(peer) != Some(keys)
        {
            return Err("stale or mismatched file request".into());
        }
        let reply = FileReply {
            version,
            link: Arc::new(parking_lot::Mutex::new(Some(self.link))),
        };
        service
            .admit_event(&request, &peer, Some(reply))
            .map_err(|e| e.to_string())
    }
}

impl DeviceEvent {
    /// Open a fresh paired channel for this event. Only its peer can propose the
    /// result and the channel cannot be re-used for another request.
    /// # Errors
    /// Rejects unavailable keys, expired grants, mismatched peers or non-file offers.
    pub fn request_file(
        mut self,
        host: &SharedHost,
        address: SocketAddr,
        stop: &Cancellation,
    ) -> Result<IncomingTransfer, String> {
        let keys = self.channel_keys().ok_or("unverified pairing")?;
        let mut link = self.connect_file(host, address, stop)?;
        let request = self.pull_request().map_err(|e| e.to_string())?;
        let mut open = Envelope::outbound::<()>(
            OutboundSpec {
                event: EventName::parse(OPEN).map_err(|e| e.to_string())?,
                from: request.from,
                target: request.target,
                trace_id: request.trace_id,
                sent_at_ms: now_ms(),
                ttl_ms: request.ttl_ms,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
        open.request_id = request.request_id;
        link.send(&open).map_err(|e| e.to_string())?;
        link.authenticate(true, &keys)
            .ok_or("authentication failed")?;
        let version = self.pull_version().to_owned();
        let event = self.pull_request().map_err(|e| e.to_string())?;
        let mut payload = Envelope::outbound(
            OutboundSpec {
                event: open.event,
                from: link.local(),
                target: link.peer(),
                trace_id: event.trace_id,
                sent_at_ms: now_ms(),
                ttl_ms: event.ttl_ms,
            },
            Some(&(version, event)),
        )
        .map_err(|e| e.to_string())?;
        payload.request_id = open.request_id;
        link.send(&payload).map_err(|e| e.to_string())?;
        link.set_read_timeout(Some(Duration::from_secs(30)));
        let response = link.receive().map_err(|e| e.to_string())?;
        let file = proposal(link, address, response)?;
        if !matches!(
            file.request().meta,
            TransferMeta::Attachment {
                context_id: None,
                ..
            }
        ) || !file.request().wait_for_approval
            || self.channel_keys() != Some(keys)
        {
            return Err("invalid file response".into());
        }
        Ok(file)
    }

    fn connect_file(
        &self,
        host: &SharedHost,
        address: SocketAddr,
        stop: &Cancellation,
    ) -> Result<PeerLink, String> {
        let (config, mut flags) = host.lock().dialling_parts();
        flags.timeout = Some(
            self.time_left()
                .map_err(|e| e.to_string())?
                .min(Duration::from_secs(3)),
        );
        let (socket, peer) = crate::peer::dial(
            address,
            &config.ours,
            crate::reading_millis(now_ms()),
            flags,
        )
        .map_err(|e| e.to_string())?;
        if peer.device_id != self.target() {
            return Err("unexpected device".into());
        }
        let stream = Interruptible::new(socket, stop).map_err(|e| e.to_string())?;
        Ok(PeerLink::new(
            stream,
            config.ours.device_id,
            peer.device_id,
            peer.agreed,
            flags,
        ))
    }
}
