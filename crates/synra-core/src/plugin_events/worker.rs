use super::{EventContext, EventService, Origin, Pending, context, policy, refusal};
use crate::dispatch::PluginSet;
use parking_lot::Mutex;
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use synra_plugin_host::CallBudget;
use synra_protocol::{ErrorCode, SynraError};

struct Lease(Arc<EventService>);
impl Drop for Lease {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.worker_running = false;
        let refused = u64::try_from(state.pending.len()).unwrap_or(u64::MAX);
        state.refused = state.refused.saturating_add(refused);
        state.pending.clear();
        state.bytes = 0;
        let metrics = state.metrics.clone();
        drop(state);
        self.0.wake.notify_all();
        if let Some(metrics) = metrics.filter(|_| refused > 0) {
            metrics.counter_add(
                &synra_observe::metrics::SeriesKey::new(
                    "plugin_event_deliveries_total",
                    [("outcome".to_owned(), "refused".to_owned())],
                ),
                refused,
            );
        }
    }
}

impl EventService {
    pub(super) fn run(self: Arc<Self>) {
        let _lease = Lease(Arc::clone(&self));
        loop {
            let next = {
                let mut state = self.state.lock();
                loop {
                    if state.stopping || state.plugins.strong_count() == 0 {
                        return;
                    }
                    if let Some(queued) = state.pending.pop_front() {
                        state.bytes = state.bytes.saturating_sub(queued.event.bytes);
                        let plugins = state.plugins.clone();
                        drop(state);
                        break (queued, plugins);
                    }
                    self.wake.wait_for(&mut state, Duration::from_millis(100));
                }
            };
            let (queued, plugins) = next;
            if let Err(error) = self.deliver(&queued, &plugins) {
                self.record(&queued.event, None, Some(error.code), false);
            }
        }
    }

    fn deliver(
        &self,
        queued: &super::Queued,
        plugins: &Weak<Mutex<PluginSet>>,
    ) -> Result<(), SynraError> {
        let pending = &queued.event;
        let plugins = plugins.upgrade().ok_or_else(stopped)?;
        if pending.deadline <= Instant::now() {
            return Err(expired());
        }
        self.check_source(pending, &plugins.lock())?;
        if matches!(pending.source, Origin::Local(_) | Origin::Remote { .. }) {
            self.observe(pending)?;
        }
        let event_json = serde_json::to_string(&EventContext {
            event: &pending.event,
            from: pending.from,
            sender_plugin_id: pending.source.plugin(),
            request_id: pending.request,
            trace_id: pending.trace,
            payload: &pending.payload,
        })
        .map_err(policy::invalid)?;
        let mut matched = false;
        for target in queued.subscribers.iter() {
            if pending.deadline <= Instant::now() {
                return Err(expired());
            }
            let (policy, grants) = match self.policy(target) {
                Ok(policy) => policy,
                Err(error) => {
                    self.record(
                        pending,
                        Some(target.plugin.clone()),
                        Some(error.code),
                        false,
                    );
                    continue;
                }
            };
            if !matches!(pending.source, Origin::Probe(_) | Origin::Approval(_))
                && !policy.accepts(pending.event.as_str(), &pending.payload)
            {
                continue;
            }
            matched = true;
            // Same-plugin traffic is independently checked against the receiving
            // version's contract. A peer's copy of the manifest is not authority.
            if matches!(pending.source, Origin::Remote { .. })
                && pending.source.plugin() == Some(&target.plugin)
                && let Err(error) = policy.emitted(pending.event.as_str(), &pending.payload)
            {
                self.record(
                    pending,
                    Some(target.plugin.clone()),
                    Some(error.code),
                    false,
                );
                continue;
            }
            if let Err(error) = pending.authorize_subscription(&grants) {
                self.record(
                    pending,
                    Some(target.plugin.clone()),
                    Some(error.code),
                    false,
                );
                continue;
            }
            if !pending.cause.take_delivery() {
                self.record(
                    pending,
                    Some(target.plugin.clone()),
                    Some(ErrorCode::RateLimited),
                    false,
                );
                continue;
            }
            let result = self.invoke(pending, &plugins, target, &event_json);
            self.record(
                pending,
                Some(target.plugin.clone()),
                result.as_ref().err().map(|error| error.code),
                result.is_ok(),
            );
        }
        if !matched {
            self.record(pending, None, None, false);
        }
        Ok(())
    }

    fn observe(&self, pending: &Pending) -> Result<(), SynraError> {
        let state = self.state.lock();
        if state.stopping {
            return Err(stopped());
        }
        let observer = state.observer.clone();
        drop(state);
        if pending.deadline <= Instant::now() {
            return Err(expired());
        }
        if let (Some(observer), Some(payload)) = (observer, pending.payload.as_object()) {
            observer(&pending.event, payload);
        }
        Ok(())
    }

    fn invoke(
        &self,
        pending: &Pending,
        plugins: &Arc<Mutex<PluginSet>>,
        target: &Arc<context::Execution>,
        event_json: &str,
    ) -> Result<(), SynraError> {
        {
            let set = PluginSet::ready(plugins, &target.plugin);
            let stopping = self.state.lock().stopping;
            if stopping {
                return Err(stopped());
            }
            if !set.event_execution_current(target) {
                return Err(stopped());
            }
            // Recheck persisted authority at the execution boundary, then release DB locks before Wasm.
            self.check_source(pending, &set)?;
            let (_, grants) = self.policy(target)?;
            pending.authorize_subscription(&grants)?;
            let remaining = pending
                .deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(expired)?;
            let mut quota = set.quota(&target.plugin).ok_or_else(stopped)?;
            quota.call_timeout_ms = quota
                .call_timeout_ms
                .min(u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX));
            if quota.call_timeout_ms == 0 {
                return Err(expired());
            }
            let _cause = context::enter_cause(pending.cause.clone());
            let _remote = super::approval::enter(pending, target);
            PluginSet::call_event(
                set,
                target,
                grants,
                event_json.to_owned(),
                CallBudget::from_quota(&quota),
                pending.trace,
            )
            .map_err(|error| SynraError::new(error.code(), error.to_string()))?
            .into_result()?;
        }
        if let Origin::Probe(recipient) = &pending.source {
            recipient.delivered()?;
        }
        Ok(())
    }

    fn check_source(&self, pending: &Pending, set: &PluginSet) -> Result<(), SynraError> {
        match &pending.source {
            Origin::Devices(_) => Ok(()),
            Origin::Probe(recipient) => recipient.check(self, set),
            Origin::Approval(recipient) => recipient.check(self, set),
            Origin::Local(source) => {
                if !set.event_execution_current(source) {
                    return Err(stopped());
                }
                let (policy, grants) = self.policy(source)?;
                policy::require(&grants, &format!("event:emit:{}", pending.event.as_str()))?;
                policy.emitted(pending.event.as_str(), &pending.payload)
            }
            // Re-check the durable relationship after waiting for the runtime or a busy handler.
            Origin::Remote {
                peer, paired_at, ..
            } => {
                if pending.from == *peer && self.pairing(*peer)? == *paired_at {
                    Ok(())
                } else {
                    Err(refusal(
                        ErrorCode::CapabilityDenied,
                        "the queued event no longer belongs to this pairing",
                        "foreignDevice",
                    ))
                }
            }
        }
    }
}

fn stopped() -> SynraError {
    refusal(
        ErrorCode::CapabilityDenied,
        "the event's runtime generation is no longer active",
        "executionChanged",
    )
}
fn expired() -> SynraError {
    refusal(
        ErrorCode::Timeout,
        "the queued event expired before execution",
        "eventExpired",
    )
}
