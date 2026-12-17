//! Invalidation hints at the execution boundary, without leaking guest data.
use super::{Arc, CallOutcome, PluginId, PluginSet};
use synra_plugin_host::Work;

/// What a caller observing a loaded plugin needs to know after a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginChange {
    /// A non-view entry point ran and may have mutated state, even on a handled error.
    Updated,
    /// Execution failed mid-call. References to the discarded guest are no longer usable.
    Discarded,
}

impl PluginChange {
    pub(in crate::dispatch::plugins) fn after(work: &Work, result: &CallOutcome) -> Option<Self> {
        if result.is_misbehaviour() {
            return Some(Self::Discarded);
        }
        // A view interaction has its own effect. Reads must never schedule another read.
        matches!(
            work,
            Work::Event { .. }
                | Work::Tick { .. }
                | Work::InvokeAction { .. }
                | Work::Execute { .. }
        )
        .then_some(Self::Updated)
    }
}

/// Receives only a plugin identity and an invalidation hint.
pub type ChangeSink = Arc<dyn Fn(&PluginId, PluginChange) + Send + Sync>;

impl PluginSet {
    /// Observe completed calls in execution order, before another call can start.
    /// The sink runs under exclusive access to this set. Only signal a waiter or
    /// update an atomic flag here. Never perform I/O or call back into the runtime.
    #[must_use]
    pub fn with_change_sink(mut self, sink: ChangeSink) -> Self {
        self.change_sink = Some(sink);
        self
    }
}
