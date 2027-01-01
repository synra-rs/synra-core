//! Durable delivery of a revocation after the channel keys have been erased.
use rusqlite::{OptionalExtension, params};

use super::{DbError, Paired, SynraDb};

fn statement(error: &rusqlite::Error) -> DbError {
    DbError::Statement {
        why: error.to_string(),
    }
}

impl SynraDb {
    /// Remove exactly this unblocked channel. Only the initiating device queues
    /// a sealed notification, in the same transaction as the deletion.
    ///
    /// # Errors
    /// Returns a storage error if either change cannot be committed.
    pub fn revoke_channel(
        &self,
        peer: &str,
        keys: &[u8; 64],
        notice: Option<(&str, &[u8])>,
    ) -> Result<bool, DbError> {
        timed_write!(self, "pairing", {
            let transaction = self
                .connection
                .unchecked_transaction()
                .map_err(|e| statement(&e))?;
            let removed = transaction.execute(
                "DELETE FROM paired_devices WHERE device_id=?1 AND blocked=0 AND channel_keys=?2",
                params![peer, keys.as_slice()],
            ).map_err(|e| statement(&e))?;
            if removed == 1
                && let Some((receipt, packet)) = notice
            {
                transaction.execute(
                    "INSERT OR REPLACE INTO pairing_revocations(device_id,receipt,packet) VALUES (?1,?2,?3)",
                    params![peer, receipt, packet],
                ).map_err(|e| statement(&e))?;
            }
            transaction.commit().map_err(|e| statement(&e))?;
            Ok(removed == 1)
        })
    }

    /// List devices with pending delivery after a restart.
    /// # Errors
    /// Returns a storage error on query failure.
    pub fn pending_revocations(&self) -> Result<Vec<String>, DbError> {
        let mut query = self
            .connection
            .prepare("SELECT device_id FROM pairing_revocations")
            .map_err(|e| statement(&e))?;
        query
            .query_map([], |row| row.get(0))
            .map_err(|e| statement(&e))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| statement(&e))
    }

    /// Get the expected receipt and the sealed packet for one peer.
    /// # Errors
    /// Returns a storage error on query failure.
    pub fn pending_revocation(&self, peer: &str) -> Result<Option<(String, Vec<u8>)>, DbError> {
        self.connection
            .query_row(
                "SELECT receipt,packet FROM pairing_revocations WHERE device_id=?1",
                [peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| statement(&e))
    }

    /// A delayed acknowledgement cannot clear a newer revocation.
    /// # Errors
    /// Returns a storage error if the write fails.
    pub fn acknowledge_revocation(&self, peer: &str, receipt: &str) -> Result<(), DbError> {
        timed_write!(self, "pairing", {
            self.connection
                .execute(
                    "DELETE FROM pairing_revocations WHERE device_id=?1 AND receipt=?2",
                    params![peer, receipt],
                )
                .map_err(|e| statement(&e))?;
            Ok(())
        })
    }

    /// Replace the channel explicitly approved for re-pairing, only if unchanged.
    /// # Errors
    /// Returns a storage error if the write fails.
    pub fn replace_channel_pair(
        &self,
        paired: &Paired,
        previous: &[u8; 64],
        keys: &[u8; 64],
    ) -> Result<bool, DbError> {
        timed_write!(self, "pairing", {
            self.connection.execute(
                "UPDATE paired_devices SET display_name=?2, platform=?3, features=?4, last_address=?5,
                 paired_at_ms=?6, last_seen_ms=?6, channel_keys=?7
                 WHERE device_id=?1 AND blocked=0 AND channel_keys=?8",
                params![paired.device_id, paired.display_name, paired.platform, paired.features,
                    paired.address, paired.paired_at_ms, keys.as_slice(), previous.as_slice()],
            ).map(|rows| rows == 1).map_err(|e| statement(&e))
        })
    }
}

#[cfg(test)]
mod tests;
