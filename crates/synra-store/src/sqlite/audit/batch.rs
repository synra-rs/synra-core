//! One SQLite transaction for a bounded group of events drained by the host.
use super::{AuditRecord, DbError, SynraDb, params};

impl SynraDb {
    /// Writes calls in queue order. A failed insert rolls back the entire group.
    ///
    /// # Errors
    ///
    /// Returns a statement error if the group cannot be committed.
    pub fn record_audit_batch(&self, entries: &[AuditRecord]) -> Result<(), DbError> {
        if entries.is_empty() {
            return Ok(());
        }
        timed_write!(self, "audit", {
            let write = || -> rusqlite::Result<()> {
                let tx = self.connection.unchecked_transaction()?;
                let mut insert = tx.prepare_cached(
                    "INSERT INTO plugin_audit (plugin_id, capability, outcome, at_ms, elapsed_ms, trace_id) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for entry in entries {
                    insert.execute(params![
                        entry.plugin_id,
                        entry.capability,
                        entry.outcome,
                        entry.at_ms,
                        entry.elapsed_ms,
                        entry.trace_id,
                    ])?;
                }
                drop(insert);
                tx.commit()
            };
            write().map_err(|error| DbError::Statement {
                why: error.to_string(),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_group_leaves_no_prefix_and_can_be_retried_in_order() -> Result<(), DbError> {
        let mut db = SynraDb::open_in_memory()?;
        db.migrate()?;
        let entries = ["first", "second"].map(|capability| AuditRecord {
            plugin_id: "@test/a".to_owned(),
            capability: capability.to_owned(),
            outcome: "allowed".to_owned(),
            at_ms: 1,
            elapsed_ms: None,
            trace_id: Some(capability.to_owned()),
        });
        db.connection.execute_batch(
            "CREATE TEMP TRIGGER refuse BEFORE INSERT ON plugin_audit WHEN NEW.capability = 'second'
             BEGIN SELECT RAISE(ABORT, 'refused'); END;",
        ).unwrap();
        db.record_audit_batch(&[])?;
        assert!(db.record_audit_batch(&entries).is_err());
        assert_eq!(db.audit_count()?, 0);
        db.connection.execute_batch("DROP TRIGGER refuse").unwrap();
        db.record_audit_batch(&entries)?;
        assert_eq!(
            db.audit_trail()?,
            entries.into_iter().rev().collect::<Vec<_>>()
        );
        Ok(())
    }
}
