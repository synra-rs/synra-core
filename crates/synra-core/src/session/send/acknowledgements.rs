//! Merge individual block confirmations in constant time. Older receivers
//! send full snapshots, which still require whole-bitmap validation.
use synra_protocol::session::{ProgressBitmap, TransferProgress};

use super::super::types::SessionError;
use super::control::BlockAck;
use super::prepared::check_transfer;
use crate::transfer::TransferSender;

pub(super) struct Acknowledgements {
    pub bitmap: ProgressBitmap,
    pub count: u32,
    pub highest: Option<u32>,
}

impl Acknowledgements {
    pub(super) fn new(total: u32) -> Self {
        Self {
            bitmap: ProgressBitmap::empty(total),
            count: 0,
            highest: None,
        }
    }

    pub(super) fn block(
        &mut self,
        sender: &TransferSender,
        ack: &BlockAck,
    ) -> Result<(), SessionError> {
        check_transfer(ack.transfer_id, sender.transfer_id())?;
        if !sender.has_sent(ack.block) {
            return Err(SessionError::BadProgress(
                "the peer acknowledged an unsent block".into(),
            ));
        }
        if !self.bitmap.contains(ack.block) {
            self.bitmap.set(ack.block);
            self.count += 1;
            self.highest = self.highest.max(Some(ack.block));
        }
        Ok(())
    }

    pub(super) fn snapshot(
        &mut self,
        sender: &TransferSender,
        progress: TransferProgress,
    ) -> Result<(), SessionError> {
        let total = self.bitmap.total_blocks();
        check_transfer(progress.transfer_id, sender.transfer_id())?;
        if progress.total_blocks != total {
            return Err(SessionError::BadProgress(
                "block count differs from the proposal".to_owned(),
            ));
        }
        let bitmap = ProgressBitmap::from_bytes(progress.received, total)
            .map_err(|why| SessionError::BadProgress(why.to_owned()))?;
        if !sender.acknowledges_only_sent(&bitmap) {
            return Err(SessionError::BadProgress(
                "the peer acknowledged an unsent block".to_owned(),
            ));
        }
        let acknowledged = bitmap.received_count();
        if self
            .bitmap
            .as_bytes()
            .iter()
            .zip(bitmap.as_bytes())
            .any(|(old, new)| old & !new != 0)
        {
            return Err(SessionError::BadProgress(
                "acknowledged block count regressed".to_owned(),
            ));
        }
        self.count = acknowledged;
        self.highest = bitmap.highest();
        self.bitmap = bitmap;
        Ok(())
    }
}
