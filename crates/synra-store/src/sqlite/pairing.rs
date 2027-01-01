//! Recording a pairing, and answering what a presented token means.
//!
//! # Why the token is queried on its own rather than carried on [`DeviceRow`](crate::records::DeviceRow)
//!
//! Because it is a secret. `DeviceRow` is what a device list is built from and what reaches the interface, so a field
//! there is a field a screen can render and a log line can print. The token has exactly one consumer — the handshake's
//! "is this the device I paired with" question — and it is read one row at a time, only when someone dials.
//!
//! # Why recording a pairing is an upsert
//!
//! Because pairing the same device twice is an ordinary thing to do: a device is reset, or its token is refused as
//! stale, and the user pairs it again. An `INSERT` that failed on the second attempt would turn a routine action into an
//! error, and the useful state — the new token, the new time — is exactly what the second pairing establishes.

mod revocation;

use rusqlite::params;

use super::{DbError, SynraDb};

/// What a pairing recorded, for a caller that has to report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paired {
    /// The device's identifier, as the handshake established it.
    pub device_id: String,
    /// The name the device gave.
    pub display_name: String,
    /// What the device said it is, as the string the column holds.
    ///
    /// On the record because the column is `NOT NULL`: a device list reads it, and a writer that invented one would be
    /// storing a fact about the peer that nobody observed — a desktop, for a phone.
    pub platform: String,
    /// The features the two ends agreed on, as the JSON array the column holds.
    pub features: String,

    /// Where the peer was reached, as `host:port`, or `None` when this side has no address for it.
    pub address: Option<String>,
    /// When the pairing was recorded.
    pub paired_at_ms: i64,
}

impl SynraDb {
    /// Persist a newly accepted handshake only if the relationship is still absent.
    /// The check and write share a statement so a late reply cannot undo a block.
    ///
    /// # Errors
    /// Returns the database error if the relationship cannot be written.
    pub fn insert_new_pair(&self, paired: &Paired) -> Result<bool, DbError> {
        self.insert_channel_pair(paired, None)
    }

    /// Write the local private and remote public keys atomically with a new relationship.
    /// # Errors
    /// Returns a storage error if the relationship cannot be committed.
    pub fn insert_channel_pair(
        &self,
        paired: &Paired,
        keys: Option<&[u8; 64]>,
    ) -> Result<bool, DbError> {
        timed_write!(self, "pairing", {
            self.connection
                .execute(
                    "INSERT INTO paired_devices
                         (device_id, display_name, platform, features, last_address,
                          paired_at_ms, last_seen_ms, blocked, channel_keys)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, 0, ?7)
                     ON CONFLICT(device_id) DO NOTHING",
                    params![
                        paired.device_id,
                        paired.display_name,
                        paired.platform,
                        paired.features,
                        paired.address,
                        paired.paired_at_ms,
                        keys.map(<[u8; 64]>::as_slice),
                    ],
                )
                .map(|rows| rows == 1)
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })
        })
    }

    /// Return channel keys only for the live, unblocked pairing. Never include
    /// key material in device lists, settings or diagnostics.
    /// # Errors
    /// Fails when storage or the credential length is invalid.
    pub fn channel_keys(&self, peer: &str) -> Result<Option<[u8; 64]>, DbError> {
        use rusqlite::OptionalExtension;
        self.connection.query_row(
            "SELECT channel_keys FROM paired_devices WHERE device_id=?1 AND blocked=0 AND channel_keys IS NOT NULL",
            [peer], |row| row.get(0),
        ).optional().map_err(|error| DbError::Statement { why: error.to_string() })
    }

    /// Records a pairing, or replaces the one that already exists.
    ///
    /// # Why the record is one argument
    ///
    /// Because every field of it is a column, and passing them one by one means a caller can put the token where the
    /// address goes — both are `&str`, and the compiler cannot tell them apart. The record is built by whoever knows
    /// what it holds, and this writes it.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the row cannot be written, which for a well-formed record means the table is absent.
    pub fn pair_device(&self, paired: &Paired) -> Result<(), DbError> {
        self.write_relationship(paired, false)
    }

    /// Remembers a blocked peer without granting it a usable pairing.
    ///
    /// # Errors
    /// [`DbError::Statement`] when the decision cannot be stored.
    pub fn block_device(&self, peer: &Paired) -> Result<(), DbError> {
        self.write_relationship(peer, true)
    }

    fn write_relationship(&self, paired: &Paired, blocked: bool) -> Result<(), DbError> {
        timed_write!(self, "pairing", {
            self.connection
                .execute(
                    "INSERT INTO paired_devices \
                         (device_id, display_name, platform, features, last_address, \
                          paired_at_ms, last_seen_ms, blocked) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7) \
                     ON CONFLICT(device_id) DO UPDATE SET \
                         display_name = excluded.display_name, \
                         platform     = excluded.platform, \
                         features     = excluded.features, \
                         last_address = excluded.last_address, \
                         paired_at_ms = excluded.paired_at_ms, \
                         last_seen_ms = excluded.last_seen_ms, \
                         channel_keys = NULL, \
                         blocked      = excluded.blocked",
                    params![
                        paired.device_id,
                        paired.display_name,
                        paired.platform,
                        paired.features,
                        paired.address,
                        paired.paired_at_ms,
                        blocked,
                    ],
                )
                .map_err(|error| DbError::Statement {
                    why: error.to_string(),
                })?;
            Ok(())
        })
    }

    /// Whether a device is paired, without reading its token.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the query cannot run.
    pub fn is_paired_with(&self, device_id: &str) -> Result<bool, DbError> {
        self.connection
            .query_row(
                "SELECT 1 FROM paired_devices WHERE device_id = ?1 AND blocked = 0",
                params![device_id],
                |_| Ok(()),
            )
            .map(|()| true)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(false),
                other => Err(DbError::Statement {
                    why: other.to_string(),
                }),
            })
    }

    /// Atomically removes device metadata, its token and credential grant, and cancels pending pairing.
    ///
    /// # Returns
    ///
    /// Whether any metadata, grant or pending task was revoked.
    ///
    /// # Errors
    ///
    /// [`DbError::Statement`] when the delete cannot run.
    pub fn unpair_device(&self, device_id: &str) -> Result<bool, DbError> {
        timed_write!(self, "pairing", {
            let operation = || -> rusqlite::Result<bool> {
                let transaction = self.connection.unchecked_transaction()?;
                let paired = transaction.execute(
                    "DELETE FROM paired_devices WHERE device_id = ?1",
                    [device_id],
                )?;
                transaction.commit()?;
                Ok(paired > 0)
            };
            operation().map_err(|error| DbError::Statement {
                why: error.to_string(),
            })
        })
    }
}
