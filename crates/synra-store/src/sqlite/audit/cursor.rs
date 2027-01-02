//! Stable boundaries for a descending trail, including calls in the same millisecond.
use super::{AuditRecord, DbError, RowError, SynraDb, columns};

/// Exclusive boundary returned by a previous page.
#[derive(Clone, Copy, Debug)]
pub struct AuditCursor {
    at_ms: i64,
    id: i64,
}

pub(super) fn read_record(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AuditRecord, RowError>> {
    Ok(AuditRecord::from_columns(
        row.get::<_, Option<String>>(0)?.as_deref(),
        row.get::<_, Option<String>>(1)?.as_deref(),
        row.get::<_, Option<String>>(2)?.as_deref(),
        row.get::<_, Option<i64>>(3)?,
        row.get::<_, Option<i64>>(4)?,
        row.get::<_, Option<String>>(5)?.as_deref(),
    ))
}

impl SynraDb {
    /// Fetches up to `limit` older entries. Resume from the last displayed row,
    /// never from a lookahead row. The boundary itself need not still exist.
    ///
    /// # Errors
    ///
    /// Returns a statement or row error if SQLite cannot read the trail.
    pub fn audit_page_for(
        &self,
        plugin_id: &str,
        before: Option<AuditCursor>,
        limit: u32,
    ) -> Result<Vec<(AuditCursor, AuditRecord)>, DbError> {
        let bound = if before.is_some() {
            "AND (at_ms, id) < (?3, ?4)"
        } else {
            ""
        };
        let sql = format!(
            "SELECT {}, id FROM plugin_audit WHERE plugin_id = ?1 {bound} ORDER BY at_ms DESC, id DESC LIMIT ?2",
            columns::AUDIT.join(", ")
        );
        let statement_error = |error: rusqlite::Error| DbError::Statement {
            why: error.to_string(),
        };
        let mut statement = self
            .connection
            .prepare_cached(&sql)
            .map_err(statement_error)?;
        let mut rows = match before {
            Some(cursor) => {
                statement.query(rusqlite::params![plugin_id, limit, cursor.at_ms, cursor.id])
            }
            None => statement.query(rusqlite::params![plugin_id, limit]),
        }
        .map_err(statement_error)?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().map_err(statement_error)? {
            let record = read_record(row).map_err(statement_error)??;
            let id = row.get(columns::AUDIT.len()).map_err(statement_error)?;
            entries.push((
                AuditCursor {
                    at_ms: record.at_ms,
                    id,
                },
                record,
            ));
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaved_inserts_do_not_shift_the_boundary() -> Result<(), DbError> {
        let mut db = SynraDb::open_in_memory()?;
        db.migrate()?;
        let append = |plugin: &str, at_ms, label: &str| {
            db.record_audit(&AuditRecord {
                plugin_id: plugin.to_owned(),
                capability: label.to_owned(),
                outcome: "allowed".to_owned(),
                at_ms,
                elapsed_ms: None,
                trace_id: None,
            })
        };
        append("@demo/a", 10, "older")?;
        append("@demo/a", 11, "first")?;
        append("@demo/b", 11, "unrelated")?;
        append("@demo/a", 11, "second")?;
        let first = db.audit_page_for("@demo/a", None, 1)?;
        let (cursor, record) = first.first().expect("first page");
        assert_eq!(record.capability, "second");
        append("@demo/a", 11, "third")?;
        append("@demo/a", 12, "newest")?;
        let rest = db.audit_page_for("@demo/a", Some(*cursor), 3)?;
        let labels: Vec<_> = rest
            .iter()
            .map(|(_, row)| row.capability.as_str())
            .collect();
        assert_eq!(labels, ["first", "older"]);
        Ok(())
    }
}
