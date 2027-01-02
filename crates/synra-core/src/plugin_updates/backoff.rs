//! Short-lived network retry state. Never overwrite a successful registry
//! answer or the persisted retry schedule for installation failures.
use std::collections::HashMap;
use synra_store::{DbError, SynraDb};

use super::{Due, due_rows, registry_setting};

const FIRST: i64 = 10 * 60_000;
const MAX: i64 = 6 * 60 * 60_000;

/// Per-host retry state used only by scheduled metadata reads.
#[derive(Default)]
pub struct MetadataBackoff {
    registry: Option<String>,
    entries: HashMap<String, Retry>,
}

struct Retry {
    updated: i64,
    order: Option<synra_store::PluginUpdateOrder>,
    failed: Option<(i64, i64)>,
}

impl MetadataBackoff {
    /// Start a pass. A new registry, installation or successful manual
    /// check discards any previous delay. Removed plugins are forgotten.
    ///
    /// # Errors
    /// Returns a store error if the schedule cannot be read.
    pub fn due(&mut self, db: &SynraDb, now: i64) -> Result<Vec<String>, DbError> {
        let rows = due_rows(db, now)?;
        let registry = registry_setting(db)?;
        if self.registry != registry {
            self.entries.clear();
            self.registry = registry;
        }
        Ok(self.select(rows, now))
    }

    fn select(&mut self, rows: Vec<Due>, now: i64) -> Vec<String> {
        let mut old = std::mem::take(&mut self.entries);
        let mut ready = Vec::new();
        for row in rows {
            let retry = old
                .remove(&row.id)
                .filter(|r| r.updated == row.updated && r.order == row.order)
                .unwrap_or(Retry {
                    updated: row.updated,
                    order: row.order,
                    failed: None,
                });
            if retry
                .failed
                .is_none_or(|(at, delay)| now < at || now >= at.saturating_add(delay))
            {
                ready.push(row.id.clone());
            }
            self.entries.insert(row.id, retry);
        }
        ready
    }

    /// Delay the next scheduled read after a non-cancelled failure.
    pub fn failed(&mut self, id: &str, now: i64) {
        if let Some(entry) = self.entries.get_mut(id) {
            let delay = entry
                .failed
                .map_or(FIRST, |(_, delay)| (delay * 2).min(MAX));
            entry.failed = Some((now, delay));
        }
    }

    /// Forget a previous failure immediately on success.
    pub fn succeeded(&mut self, id: &str) {
        self.entries.remove(id);
    }
}

#[test]
fn delays_are_bounded_and_only_follow_the_same_installation() {
    let mut retries = MetadataBackoff::default();
    let rows = |updated| {
        vec![Due {
            id: "a".into(),
            updated,
            order: None,
        }]
    };
    assert_eq!(retries.select(rows(0), 0), ["a"]);
    retries.failed("a", 0);
    assert!(retries.select(rows(0), FIRST - 1).is_empty());
    assert_eq!(retries.select(rows(0), FIRST), ["a"]);
    retries.failed("a", FIRST);
    assert!(retries.select(rows(0), FIRST * 2).is_empty());
    assert_eq!(retries.select(rows(1), FIRST * 2), ["a"]);
    for _ in 0..20 {
        retries.failed("a", 0);
    }
    assert!(retries.select(rows(1), MAX - 1).is_empty());
    assert_eq!(retries.select(rows(1), MAX), ["a"]);
    retries.succeeded("a");
    assert!(retries.entries.is_empty());
}
