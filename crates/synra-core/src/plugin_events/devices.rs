//! Local invalidation only. The guest reads current data through gated device-list.
use super::{EVENT_TTL, EventService, Origin, Pending, context, policy};
use std::{sync::Arc, time::Instant};
use synra_protocol::{
    DeviceId, RequestId, SynraError, TraceId,
    event::{EventName, builtin},
};

impl EventService {
    /// A hint for skipping comparisons when nobody is listening.
    #[must_use]
    pub fn watches_devices(&self) -> bool {
        let state = self.state.lock();
        !state.stopping && !state.device_subscribers.is_empty()
    }

    /// Signal a change in the host's public view of paired devices.
    /// Multiple changes waiting for the same set of instances share one empty notification.
    ///
    /// # Errors
    /// Reports a full queue or an unavailable worker. No device data is retained for retries.
    pub fn notify_devices_changed(self: &Arc<Self>, local_id: DeviceId) -> Result<(), SynraError> {
        let mut state = self.state.lock();
        let Some(runtime) = state.runtime else {
            return Ok(());
        };
        if state.stopping || state.device_subscribers.is_empty() {
            return Ok(());
        }
        let subscribers = Arc::clone(&state.device_subscribers);
        let deadline = Instant::now() + EVENT_TTL;
        if let Some(previous) = state.pending.iter_mut().rev().find(|item| {
            matches!(item.event.source, Origin::Devices(_))
                && Arc::ptr_eq(&item.subscribers, &subscribers)
        }) {
            previous.event.deadline = deadline;
            return Ok(());
        }
        let event = Pending {
            event: EventName::parse(builtin::DEVICE_CHANGED).map_err(policy::invalid)?,
            source: Origin::Devices(runtime),
            from: local_id,
            request: RequestId::new(),
            trace: TraceId::new(),
            payload: serde_json::json!({}),
            bytes: 2,
            deadline,
            cause: context::Cause::root(runtime),
        };
        self.enqueue_locked(&mut state, event)?;
        drop(state);
        self.wake.notify_one();
        Ok(())
    }
}
