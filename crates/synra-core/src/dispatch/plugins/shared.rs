//! Each loaded generation owns one serial guest lane. Never wait for the
//! registry from inside a lane. Lifecycle operations can then drain a lane
//! before releasing the generation's resources.
use super::{
    Arc, AuditSink, Backend, CallBudget, CallOutcome, ChangeSink, HealthSink, Loaded, Mutex,
    PluginId, PluginSet, PluginSetError,
};
use parking_lot::MutexGuard;
use synra_plugin_host::Work;
use synra_protocol::TraceId;

pub(super) struct Slot {
    pub(super) version: String,
    pub(super) guest: Arc<Mutex<Loaded>>,
}

impl Slot {
    pub(super) fn new(version: String, loaded: Loaded) -> Self {
        Self {
            version,
            guest: Arc::new(Mutex::new(loaded)),
        }
    }

    pub(super) fn wait(&self) {
        drop(self.guest.lock());
    }
}

/// Keep only thread-safe services alive during execution. No second registry,
/// lifecycle owner or independent rate budget is created.
pub(super) struct Runner {
    pub(super) backend: Backend,
    pub(super) host: Arc<dyn synra_plugin_host::host_calls::Host>,
    pub(super) audit: Arc<Mutex<synra_observe::audit::AuditRing>>,
    pub(super) audit_sink: Option<AuditSink>,
    pub(super) health_sink: Option<HealthSink>,
    pub(super) change_sink: Option<ChangeSink>,
    pub(super) metrics: Option<Arc<synra_observe::metrics::RingRecorder>>,
}

impl From<&PluginSet> for Runner {
    fn from(set: &PluginSet) -> Self {
        Self {
            backend: set.backend.clone(),
            host: Arc::clone(&set.host),
            audit: Arc::clone(&set.audit),
            audit_sink: set.audit_sink.clone(),
            health_sink: set.health_sink.clone(),
            change_sink: set.change_sink.clone(),
            metrics: set.metrics.clone(),
        }
    }
}

impl PluginSet {
    /// Wait without occupying the registry. Check the current generation,
    /// grant revision and deadline under the returned guard before dispatch.
    pub fn ready<'a>(shared: &'a Mutex<Self>, id: &PluginId) -> MutexGuard<'a, Self> {
        loop {
            let set = shared.lock();
            let Some(slot) = set.loaded.get(id) else {
                return set;
            };
            if slot.guest.try_lock().is_some() {
                return set;
            }
            let busy = Arc::clone(&slot.guest);
            drop(set);
            drop(busy.lock());
        }
    }

    /// Consume the validated registry guard and execute only under the
    /// selected generation's lock. Other plugins can run at the same time.
    ///
    /// # Errors
    /// Reports missing, faulted or exhausted plugins as in [Self::call_traced].
    pub fn call_shared(
        set: MutexGuard<'_, Self>,
        id: &PluginId,
        work: &Work,
        budget: CallBudget,
        now_ms: u64,
        trace: Option<TraceId>,
    ) -> Result<CallOutcome, PluginSetError> {
        let slot = set
            .loaded
            .get(id)
            .ok_or_else(|| PluginSetError::NotLoaded { id: id.clone() })?;
        let guest = Arc::clone(&slot.guest);
        let mut loaded = guest.lock();
        let runner = Runner::from(&*set);
        drop(set);
        runner.run(&mut loaded, id, work, budget, now_ms, trace)
    }
}
