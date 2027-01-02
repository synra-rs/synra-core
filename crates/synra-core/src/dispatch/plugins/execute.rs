mod instance;

use super::{
    Arc, CallBudget, CallOutcome, Health, Loaded, PluginId, PluginSet, PluginSetError, State,
    Transition,
};

impl PluginSet {
    /// Runs one entry point on one plugin.
    ///
    /// # Errors
    ///
    /// [`PluginSetError::NotLoaded`] when the plugin is not here. A guest that *failed while running* is a
    /// [`CallOutcome`], not an error — a trap is something the caller decides about, and turning it into a failure here
    /// would mean the kernel could not tell "the plugin refused" from "the plugin is broken".
    pub fn call(
        &mut self,
        id: &PluginId,
        work: &synra_plugin_host::Work,
        budget: CallBudget,
        now_ms: u64,
    ) -> Result<CallOutcome, PluginSetError> {
        self.call_traced(id, work, budget, now_ms, None)
    }

    /// The same call, stamped with the trace of the user action it belongs to.
    ///
    /// # Errors
    ///
    /// As [`Self::call`].
    /// For a shared registry, prefer [`Self::call_shared`] to release the lock during guest work.
    pub fn call_traced(
        &mut self,
        id: &PluginId,
        work: &synra_plugin_host::Work,
        budget: CallBudget,
        now_ms: u64,
        trace: Option<synra_protocol::ids::TraceId>,
    ) -> Result<CallOutcome, PluginSetError> {
        let slot = self
            .loaded
            .get(id)
            .ok_or_else(|| PluginSetError::NotLoaded { id: id.clone() })?;
        super::shared::Runner::from(&*self).run(
            &mut slot.guest.lock(),
            id,
            work,
            budget,
            now_ms,
            trace,
        )
    }
}

impl super::shared::Runner {
    pub(super) fn run(
        &self,
        loaded: &mut Loaded,
        id: &PluginId,
        work: &synra_plugin_host::Work,
        budget: CallBudget,
        now_ms: u64,
        trace: Option<synra_protocol::ids::TraceId>,
    ) -> Result<CallOutcome, PluginSetError> {
        let _scope = synra_observe::trace_scope::enter(trace);
        if let State::Faulted { reason, .. } = loaded.lifecycle.state() {
            return Err(PluginSetError::Faulted {
                id: id.clone(),
                reason: reason.clone(),
            });
        }
        let _execution = crate::plugin_events::context::enter(Arc::clone(&loaded.execution));
        let handle = match loaded.pool.acquire(None, now_ms) {
            Ok(handle) => handle,
            // A plugin at its instance limit is reported, not waited on. The caller turns this into something the user
            // can act on; a retry loop here would hide the limit by turning it into latency.
            Err(_) => {
                return Err(PluginSetError::AtInstanceLimit { id: id.clone() });
            }
        };
        let started = std::time::Instant::now();
        // ★ Whether this handle already had an instance when the call started. That is exactly what a "pool hit" means
        // — the pool handed out a warm slot — and it is knowable here because `live` is the set's own map, not the pool's.
        let had_instance = loaded.live.contains_key(&handle);
        let outcome = Self::run_on(&self.backend, &self.host, loaded, id, handle, work, budget);
        // ★ The plugin group's counter and latency, recorded here because this is the one funnel every call goes through —
        // the matcher's `can-handle`, an action invocation and a lifecycle tick all pass `call`.
        //
        // The interface comes from `Work::interface`, which is the protocol's own spelling (`share`, `actions`,
        // `lifecycle`); a second match here would be the third vocabulary for the same three names.
        if let Some(metrics) = &self.metrics {
            let labels = [
                ("interface".to_owned(), work.interface().to_owned()),
                ("plugin".to_owned(), id.as_str().to_owned()),
            ];
            metrics.counter_inc(&synra_observe::metrics::SeriesKey::new(
                "plugin_calls_total",
                labels.clone(),
            ));
            metrics.histogram_observe(
                &synra_observe::metrics::SeriesKey::new("plugin_call_duration_us", labels),
                started.elapsed().as_secs_f64() * 1_000_000.0,
            );
        }
        // ★ A call the plugin misbehaved in counts against its health, which nothing did before.
        //
        // The ladder in `quota::Budget` was reached only by rate-limit refusals, so a plugin that trapped on every call was
        // never degraded: a trap is not a rate, it produced no refusals, nothing counted, and a plugin that could not run
        // kept being asked. `12` recorded that as a missing path, and this is the missing call.
        //
        // Here rather than inside `run_on` because this is where the clock is and where the plugin's own `Budget` is
        // reachable — `run_on` takes the *call* budget, which is a different type with a different job.
        if outcome.as_ref().is_ok_and(CallOutcome::is_misbehaviour) {
            let before = loaded.authority.budget.health();
            loaded.authority.budget.record_misbehaviour(now_ms);
            let after = loaded.authority.budget.health();
            // ★ The health rung is a fact the window can draw, and until this line nothing told it: `PluginHealthChanged`
            // existed in the contract with no publisher. The sink is called only when the rung actually moved, so a
            // plugin that traps ten times at `good` does not produce ten identical events.
            if after != before {
                let report = loaded.authority.budget.report();
                if let Some(sink) = &self.health_sink {
                    sink(id, &report.health, &report.explanation);
                }
                // ★ When the ladder reaches the bottom, the lifecycle follows it. A plugin that trapped, timed out or
                // exhausted its fuel often enough is `Faulted`, and every later call is refused above until a user
                // re-enables it (which reloads) — a health rung nobody enforces is a report, not a decision.
                if after == Health::Faulted {
                    let _ = loaded.lifecycle.apply(Transition::Fault {
                        reason: report.explanation,
                    });
                }
            }
            // ★ And the counter the plugin's card can show without reading its health ladder: a plugin that trapped five
            // times is a different story from one that has never run. The outcome is the protocol's own name (`trap`,
            // `timeout`, …), so "why did it fault" is a label rather than a second counter per kind.
            if let Some(metrics) = &self.metrics {
                let outcome = outcome.as_ref().map_or("unknown", CallOutcome::as_str);
                metrics.counter_inc(&synra_observe::metrics::SeriesKey::new(
                    "plugin_faulted_total",
                    [
                        ("outcome".to_owned(), outcome.to_owned()),
                        ("plugin".to_owned(), id.as_str().to_owned()),
                    ],
                ));
            }
        }
        // ★ The instance's memory, read after the call and before the pool releases the handle: it is the only moment
        // the set can see how much the plugin is holding, and the number is what the design's `plugin_memory_bytes` gauge
        // names. A gauge rather than a delta, because memory can be given back.
        if let Some(metrics) = &self.metrics
            && let Some(instance) = loaded.live.get(&handle)
        {
            metrics.gauge_set(
                &synra_observe::metrics::SeriesKey::new(
                    "plugin_memory_bytes",
                    [("plugin".to_owned(), id.as_str().to_owned())],
                ),
                i64::try_from(instance.memory_bytes()).unwrap_or(i64::MAX),
            );
            // ★ And the fuel the call spent, when the engine counts it: a histogram because the question is "how close to
            // the budget does this plugin run", which is a distribution rather than a current value.
            if let Some(fuel) = instance.last_fuel_consumed() {
                #[allow(clippy::cast_precision_loss)]
                metrics.histogram_observe(
                    &synra_observe::metrics::SeriesKey::new(
                        "plugin_fuel_consumed",
                        [("plugin".to_owned(), id.as_str().to_owned())],
                    ),
                    fuel as f64,
                );
            }
        }
        if let Some(metrics) = &self.metrics {
            let counter = if had_instance {
                "plugin_pool_hit_total"
            } else {
                "plugin_pool_miss_total"
            };
            metrics.counter_inc(&synra_observe::metrics::SeriesKey::new(counter, []));
        }
        // A retired or unknown handle can never be reused. Its store must go with it.
        if !matches!(loaded.pool.release(handle, now_ms), Ok(false)) {
            loaded.live.remove(&handle);
        }
        if loaded.live.is_empty() {
            PluginSet::clear_memory_gauge(self.metrics.as_deref(), id);
        }
        // ★ Drained **after** the call, not inside it: the entries are produced while the guest runs, and the ring lives
        // behind the set that the caller is borrowing. Collecting here is also what keeps the buffer one call deep.
        PluginSet::drain_audit(loaded, &self.audit, self.audit_sink.as_ref(), trace);
        if let (Some(sink), Ok(result)) = (&self.change_sink, &outcome)
            && let Some(change) = super::PluginChange::after(work, result)
        {
            sink(id, change);
        }
        outcome
    }
}
