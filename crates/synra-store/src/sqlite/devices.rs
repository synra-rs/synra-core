use rusqlite::{OptionalExtension, params};

use crate::records::{DeviceRow, RowError, Seen, SeenDeviceRow};

use super::{DbError, SynraDb};

impl SynraDb {
    /// Return the last known endpoint only for an approved, unblocked peer.
    ///
    /// # Errors
    /// Returns a statement error when the device table cannot be read.
    pub fn paired_address(&self, device_id: &str) -> Result<Option<String>, DbError> {
        let failure = |error: rusqlite::Error| DbError::Statement {
            why: error.to_string(),
        };
        self.connection
            .prepare_cached(
                "SELECT last_address FROM paired_devices \
                 WHERE device_id = ?1 AND blocked = 0 AND last_address IS NOT NULL",
            )
            .map_err(failure)?
            .query_row([device_id], |row| row.get(0))
            .optional()
            .map_err(failure)
    }

    /// Records that a device was heard from, or refreshes the record of one that already was.
    ///
    /// # Why this is an upsert keyed on the device rather than on the sighting
    ///
    /// Because discovery announces the same machine on every scan, and one row per announcement would be a table that
    /// grows without bound for a device sitting on the same desk. What matters is *when it was last heard*, which is the
    /// one value that changes — and `first_seen_ms` is written only when the row is new, so it stays the first time.
    ///
    /// # Why `source` is carried rather than inferred
    ///
    /// Because "which network path heard this" is what a user is told when a device turns out to be unreachable, and a
    /// value invented at read time would be a guess about where the row came from.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the write is refused.
    pub fn record_seen_device(&self, seen: &Seen) -> Result<(), DbError> {
        timed_write!(self, "device", {
            self.connection
                .execute(
                    "INSERT INTO devices_seen \
                         (device_id, display_name, platform, first_seen_ms, last_seen_ms, source) \
                     VALUES (?1, ?2, ?3, ?4, ?4, ?5) \
                     ON CONFLICT (device_id) DO UPDATE SET \
                         display_name = ?2, \
                         platform = ?3, \
                         -- ★ Never moved forward. A device that was seen six months ago and is seen again has been seen
                         -- continuously in the sense that matters, and the first sighting is the fact a user wants.
                         last_seen_ms = MAX(last_seen_ms, ?4), \
                         source = ?5",
                    params![
                        seen.device_id.as_str(),
                        seen.display_name.as_str(),
                        seen.platform.as_str(),
                        seen.seen_at_ms,
                        seen.source.as_str()
                    ],
                )
                .map_err(|error| DbError::Statement { why: error.to_string() })?;
            Ok(())
        })
    }

    /// Remove only the confirmed discovery record. A paired or blocked peer
    /// must be managed through the separate relationship commands.
    ///
    /// # Errors
    /// Returns a statement error if the device tables cannot be accessed.
    pub fn forget_seen_device(&self, id: &str, name: &str) -> Result<bool, DbError> {
        self.forget_seen_devices(&[(id, name)])
    }

    /// Remove exactly the reviewed records. Roll back the entire batch if
    /// any device is missing, renamed, paired or blocked.
    ///
    /// # Errors
    /// Returns a statement error if the transaction cannot complete.
    pub fn forget_seen_devices(&self, rows: &[(impl AsRef<str>, &str)]) -> Result<bool, DbError> {
        timed_write!(self, "device", {
            let operation = || -> rusqlite::Result<bool> {
                let tx = self.connection.unchecked_transaction()?;
                let mut delete = tx.prepare(
                    "DELETE FROM devices_seen WHERE device_id = ?1 AND display_name = ?2 \
                     AND NOT EXISTS (SELECT 1 FROM paired_devices WHERE device_id = ?1)",
                )?;
                for (id, name) in rows {
                    if delete.execute(params![id.as_ref(), name])? != 1 {
                        return Ok(false);
                    }
                }
                drop(delete);
                tx.commit()?;
                Ok(!rows.is_empty())
            };
            operation().map_err(|error| DbError::Statement {
                why: error.to_string(),
            })
        })
    }

    /// Flush a cached timestamp without recreating a forgotten sighting.
    ///
    /// # Errors
    /// Returns a statement error if discovery history cannot be updated.
    pub fn flush_seen_device(&self, seen: &Seen) -> Result<(), DbError> {
        timed_write!(self, "device", {
            self.connection
                .execute(
                    "UPDATE devices_seen SET last_seen_ms = MAX(last_seen_ms, ?2) WHERE device_id = ?1",
                    params![seen.device_id, seen.seen_at_ms],
                )
                .map(|_| ())
                .map_err(|error| DbError::Statement { why: error.to_string() })
        })
    }

    /// Read one paired device without materializing the discovery history.
    ///
    /// # Errors
    /// As [`SynraDb::paired_devices`].
    pub fn paired_device(&self, id: &str) -> Result<Option<DeviceRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM paired_devices WHERE device_id = ?1",
            crate::records::columns::DEVICE.join(", ")
        );
        self.connection
            .prepare_cached(&sql)
            .and_then(|mut query| query.query_row([id], decode_paired_device).optional())
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            .transpose()
            .map_err(DbError::from)
    }

    /// Read one seen device without materializing the discovery history.
    ///
    /// # Errors
    /// As [`SynraDb::paired_devices`].
    pub fn seen_device(&self, id: &str) -> Result<Option<SeenDeviceRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM devices_seen WHERE device_id = ?1",
            crate::records::columns::SEEN_DEVICE.join(", ")
        );
        self.connection
            .prepare_cached(&sql)
            .and_then(|mut query| query.query_row([id], decode_seen_device).optional())
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            .transpose()
            .map_err(DbError::from)
    }

    /// Every paired device, ordered by name so two runs agree.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`], or [`DbError::Row`] for a row the schema should not have allowed.
    pub fn paired_devices(&self) -> Result<Vec<DeviceRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM paired_devices ORDER BY display_name, device_id",
            crate::records::columns::DEVICE.join(", ")
        );
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;
        let rows = statement
            .query_map([], decode_paired_device)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            .collect::<Result<Vec<Result<DeviceRow, RowError>>, _>>()
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;

        rows.into_iter()
            .collect::<Result<Vec<DeviceRow>, RowError>>()
            .map_err(DbError::from)
    }

    /// Every device the kernel has merely heard from.
    ///
    /// # Errors
    ///
    /// As [`SynraDb::paired_devices`].
    pub fn seen_devices(&self) -> Result<Vec<SeenDeviceRow>, DbError> {
        let sql = format!(
            "SELECT {} FROM devices_seen ORDER BY last_seen_ms DESC, device_id",
            crate::records::columns::SEEN_DEVICE.join(", ")
        );
        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;
        let rows = statement
            .query_map([], decode_seen_device)
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?
            .collect::<Result<Vec<Result<SeenDeviceRow, RowError>>, _>>()
            .map_err(|error| DbError::Statement {
                why: error.to_string(),
            })?;

        rows.into_iter()
            .collect::<Result<Vec<SeenDeviceRow>, RowError>>()
            .map_err(DbError::from)
    }

    /// Forgets all but the most recently heard `keep` devices.
    ///
    /// # Returns
    ///
    /// How many rows were removed, so a caller can report what it did rather than claim it did something.
    ///
    /// # Why this table needs a ceiling at all
    ///
    /// Because discovery announces every machine on the network, and a kernel that listens on a shared network — an office,
    /// a café, a train — hears a new device every few minutes for as long as it runs. The design gives it a retention
    /// ("keep the most recent 500", `17 §6`) and until this nothing enforced it, so the table was the one GC target in that
    /// section that was actually filling up.
    ///
    /// # Why the ordering is `last_seen_ms` and then the identifier
    ///
    /// Because two devices heard in the same millisecond have to be ordered *somehow* that does not depend on the order
    /// SQLite happens to return them: without the tie-break, which of the pair is kept could differ between two runs of the
    /// same sweep, and a test could not assert anything about it.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the delete is refused.
    pub fn forget_seen_devices_beyond(&self, keep: usize) -> Result<usize, DbError> {
        timed_write!(self, "device", {
            // The subquery names what to keep and the delete removes everything else. Written as `NOT IN` rather than as
            // a comparison against a timestamp because "the most recent N" is not a threshold: a device heard at the same
            // moment as another may be inside the window or outside it depending on the count, and a timestamp cutoff
            // cannot say so.
            self.connection
                .execute(
                    "DELETE FROM devices_seen WHERE device_id NOT IN ( \
                         SELECT device_id FROM devices_seen ORDER BY last_seen_ms DESC, device_id LIMIT ?1 \
                     )",
                    params![i64::try_from(keep).unwrap_or(i64::MAX)],
                )
                .map_err(|error| DbError::Statement { why: error.to_string() })
        })
    }
}

fn decode_paired_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DeviceRow, RowError>> {
    Ok(DeviceRow::from_columns(
        crate::records::DeviceText {
            device_id: row.get::<_, Option<String>>(0)?.as_deref(),
            display_name: row.get::<_, Option<String>>(1)?.as_deref(),
            platform: row.get::<_, Option<String>>(2)?.as_deref(),
            features: row.get::<_, Option<String>>(3)?.as_deref(),
            address: row.get::<_, Option<String>>(7)?.as_deref(),
        },
        crate::records::DeviceNumbers {
            paired_at_ms: row.get::<_, Option<i64>>(4)?,
            last_seen_ms: row.get::<_, Option<i64>>(5)?,
            blocked: row.get::<_, Option<i64>>(6)?,
        },
    ))
}

fn decode_seen_device(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<SeenDeviceRow, RowError>> {
    Ok(SeenDeviceRow::from_columns(
        row.get::<_, Option<String>>(0)?.as_deref(),
        row.get::<_, Option<String>>(1)?.as_deref(),
        row.get::<_, Option<String>>(2)?.as_deref(),
        row.get::<_, Option<i64>>(3)?,
        row.get::<_, Option<i64>>(4)?,
        row.get::<_, Option<String>>(5)?.as_deref(),
    ))
}
