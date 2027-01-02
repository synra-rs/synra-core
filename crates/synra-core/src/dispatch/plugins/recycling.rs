use super::{InstancePolicy, PluginId, PluginSet};
use synra_observe::metrics::{RingRecorder, SeriesKey};

impl PluginSet {
    /// Drop idle stateless guests without unloading compiled code or resetting permissions.
    /// A stateful guest may be awaiting a response even after a long silence.
    pub fn evict_idle_stateless(&mut self, now_ms: u64) -> usize {
        let mut dropped = 0;
        for (id, slot) in &self.loaded {
            let Some(mut guest) = slot.guest.try_lock() else {
                continue;
            };
            let loaded = &mut *guest;
            if loaded.pool.policy() != InstancePolicy::Stateless || loaded.live.is_empty() {
                continue;
            }
            for handle in loaded.pool.evict_idle(now_ms) {
                if loaded.live.remove(&handle).is_some() {
                    dropped += 1;
                }
            }
            if loaded.live.is_empty() {
                Self::clear_memory_gauge(self.metrics.as_deref(), id);
            }
        }
        dropped
    }

    pub(super) fn clear_memory_gauge(metrics: Option<&RingRecorder>, id: &PluginId) {
        if let Some(metrics) = metrics {
            metrics.gauge_set(
                &SeriesKey::new(
                    "plugin_memory_bytes",
                    [("plugin".to_owned(), id.as_str().to_owned())],
                ),
                0,
            );
        }
    }
}
