//! The unauthenticated opening names only a protocol. File metadata and the
//! plugin destination travel inside a fresh paired channel.
use super::{IncomingTransfer, attachment::proposal};
use crate::{PeerLink, plugin_events::EventService};
use std::net::SocketAddr;
use synra_protocol::{
    PluginId, TraceId,
    envelope::{Envelope, OutboundSpec},
    event::EventName,
    session::{TransferKind, TransferMeta, TransferRequest},
};
use synra_store::sqlite::now_ms;

pub(super) const OPEN: &str = "_synra.file.push";

/// An unopened file channel. The handshake alone cannot generate a consent prompt.
pub struct FilePush {
    link: PeerLink,
    address: SocketAddr,
}

impl FilePush {
    pub(super) fn new(
        link: PeerLink,
        address: SocketAddr,
        open: &Envelope,
    ) -> Result<Self, String> {
        if open.target != link.local() || open.reply_to.is_some() || open.payload.is_some() {
            return Err("invalid file channel".into());
        }
        Ok(Self { link, address })
    }

    /// Verify the live pairing before returning a plugin file proposal.
    ///
    /// # Errors
    /// Fails for missing or changed credentials, a disconnected peer or an invalid proposal.
    pub fn receive(mut self, service: &EventService) -> Result<IncomingTransfer, String> {
        let peer = self.link.peer();
        let keys = service.channel_keys(peer).ok_or("unverified pairing")?;
        self.link
            .authenticate_push(false, &keys)
            .ok_or("file authentication failed")?;
        let request = self.link.receive().map_err(|e| e.to_string())?;
        if service.channel_keys(peer) != Some(keys) {
            return Err("pairing changed".into());
        }
        proposal(self.link, self.address, request, Route::Push)
    }
}

impl PeerLink {
    /// Protect a fresh connection for one ordinary plugin file offer. The caller
    /// retains the connection only on success and must still check the sending grant.
    ///
    /// # Errors
    /// Fails when the peer does not prove possession of the current pairing keys.
    pub fn open_file_push(mut self, service: &EventService) -> Result<Self, String> {
        let peer = self.peer();
        let keys = service.channel_keys(peer).ok_or("unverified pairing")?;
        let open = Envelope::outbound::<()>(
            OutboundSpec {
                event: EventName::parse(OPEN).map_err(|e| e.to_string())?,
                from: self.local(),
                target: peer,
                trace_id: TraceId::new(),
                sent_at_ms: now_ms(),
                ttl_ms: None,
            },
            None,
        )
        .map_err(|e| e.to_string())?;
        self.send(&open).map_err(|e| e.to_string())?;
        self.authenticate_push(true, &keys)
            .ok_or("file authentication failed")?;
        if service.channel_keys(peer) != Some(keys) {
            return Err("pairing changed".into());
        }
        Ok(self)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Route<'a> {
    Package,
    Push,
    Pull(&'a PluginId),
}

impl Route<'_> {
    pub(super) fn accepts(&self, request: &TransferRequest) -> bool {
        if !request.wait_for_approval {
            return false;
        }
        match (&request.kind, &request.meta, request.sync_session_id) {
            (TransferKind::Attachment, TransferMeta::PluginFile { plugin_id, .. }, None) => {
                match self {
                    Self::Push => true,
                    Self::Pull(expected) => *expected == plugin_id,
                    Self::Package => false,
                }
            }
            (TransferKind::PluginBundle, TransferMeta::PluginBundle { version, .. }, Some(_)) => {
                matches!(self, Self::Package)
                    && (1..=crate::install::MAX_PACKAGE_BYTES).contains(&request.byte_length)
                    && version.len() <= 64
                    && synra_plugin_api::manifest::compare_versions(version, version).is_ok()
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::TransferSender;

    #[test]
    fn ordinary_connections_and_other_plugins_cannot_claim_a_file() {
        let dir = crate::test_support::temp_dir("routed-file");
        let path = dir.path().join("data");
        std::fs::write(&path, b"ok").unwrap();
        let mut request = TransferSender::open(&path, 1024).unwrap().request();
        request.wait_for_approval = true;
        assert!(!Route::Push.accepts(&request));
        let plugin = PluginId::parse("@test/one").unwrap();
        let other = PluginId::parse("@test/two").unwrap();
        request.meta = TransferMeta::PluginFile {
            plugin_id: plugin.clone(),
            file_name: "data".into(),
        };
        assert!(Route::Push.accepts(&request));
        assert!(Route::Pull(&plugin).accepts(&request));
        assert!(!Route::Pull(&other).accepts(&request));
        assert!(!Route::Package.accepts(&request));
        request.wait_for_approval = false;
        assert!(!Route::Push.accepts(&request));
    }
}
