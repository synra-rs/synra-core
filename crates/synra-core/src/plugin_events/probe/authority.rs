//! Revalidate the original pairing and grants before dialing, sending and delivering.
use super::{Binding, EventService, Recipient, policy, refusal};
use crate::dispatch::PluginSet;
use std::time::{Duration, Instant};
use synra_capability::CapabilitySet;
use synra_protocol::{DeviceId, ErrorCode, PluginId, RequestId, SynraError};

pub(super) fn stale() -> SynraError {
    refusal(
        ErrorCode::CapabilityDenied,
        "the status check is no longer current",
        "staleProbe",
    )
}

impl Binding {
    pub(super) fn authorize(&self, grants: &CapabilitySet) -> Result<(), SynraError> {
        policy::require(grants, "device:list")?;
        policy::require(grants, &format!("device:send:{}", self.peer))
    }

    fn validate(&self, service: &EventService, plugin: &PluginId) -> Result<(), SynraError> {
        if service.send_revision(plugin)? != self.revision
            || service.pairing(self.peer)? != self.paired_at
        {
            return Err(stale());
        }
        Ok(())
    }
}

impl Recipient {
    pub(in crate::plugin_events) fn authorize(
        &self,
        grants: &CapabilitySet,
    ) -> Result<(), SynraError> {
        self.binding.authorize(grants)
    }

    pub(in crate::plugin_events) fn check(
        &self,
        service: &EventService,
        set: &PluginSet,
    ) -> Result<(), SynraError> {
        if !set.event_execution_current(&self.source)
            || self
                .source
                .probe
                .lock()
                .as_ref()
                .is_none_or(|p| p.id != self.ticket)
        {
            return Err(stale());
        }
        self.binding.validate(service, &self.source.plugin)
    }

    pub(super) fn validate(&self, service: &EventService) -> Result<(), SynraError> {
        let plugins = {
            let state = service.state.lock();
            if state.stopping || state.runtime != Some(self.source.runtime) {
                return Err(stale());
            }
            state.plugins.upgrade().ok_or_else(stale)?
        };
        self.check(service, &plugins.lock())?;
        let (_, grants) = service.policy(&self.source)?;
        self.authorize(&grants)
    }

    pub(in crate::plugin_events) fn delivered(&self) -> Result<(), SynraError> {
        if !self.missing {
            return Ok(());
        }
        let mut slot = self.source.probe.lock();
        let probe = slot
            .as_mut()
            .filter(|p| p.id == self.ticket)
            .ok_or_else(stale)?;
        probe.missing = Some((self.binding, Instant::now() + Duration::from_secs(120)));
        drop(slot);
        Ok(())
    }
}

impl EventService {
    /// Resolve a trusted local confirmation request. The caller cannot substitute a peer.
    /// This operation grants no right to install or activate a package.
    ///
    /// # Errors
    /// Fails on expiry, replacement, unpairing, stale permissions or any answer except explicit absence.
    pub fn missing_peer(
        &self,
        plugin: &PluginId,
        ticket: RequestId,
    ) -> Result<DeviceId, SynraError> {
        self.missing_peer_until(plugin, ticket)
            .map(|(peer, _)| peer)
    }

    /// Give a confirmation panel the original deadline without extending the receipt.
    /// Revalidate on confirmation because a newer selection can revoke it earlier.
    ///
    /// # Errors
    /// Fails under the same conditions as [`Self::missing_peer`].
    pub fn missing_peer_until(
        &self,
        plugin: &PluginId,
        ticket: RequestId,
    ) -> Result<(DeviceId, Instant), SynraError> {
        let source = self
            .state
            .lock()
            .subscribers
            .iter()
            .find(|source| &source.plugin == plugin)
            .cloned()
            .ok_or_else(stale)?;
        let (binding, expiry) = source
            .probe
            .lock()
            .as_ref()
            .filter(|p| p.id == ticket)
            .and_then(|p| p.missing)
            .ok_or_else(stale)?;
        let recipient = Recipient {
            source,
            binding,
            ticket,
            missing: true,
        };
        recipient.validate(self)?;
        if Instant::now() >= expiry {
            return Err(stale());
        }
        Ok((binding.peer, expiry))
    }
}
