mod source;

use source::Source;
use std::path::Path;

use synra_protocol::ids::TransferId;
use synra_protocol::session::{ProgressBitmap, TransferKind, TransferMeta, TransferRequest};

use super::digest::ObjectDigest;
use super::error::TransferError;
use super::lifecycle::AcknowledgedProgress;
use super::plan::{Block, plan_blocks};

/// What a sender is doing with a file.
pub struct TransferSender {
    transfer_id: TransferId,
    source: Source,
    byte_length: u64,
    chunk_size: u32,
    digest: ObjectDigest,
    blocks: Vec<Block>,
    /// Which blocks have been handed out, so a resend is possible without re-reading the file's plan.
    sent: ProgressBitmap,
    /// What kind of thing is being sent.
    ///
    /// ★ A field rather than a constant inside `request()`, which is where it used to be — and that meant a plugin
    /// bundle announced itself as an attachment. The receiver believes the request: it decides where the bytes go, and
    /// how to describe the file it wrote, from exactly these two values.
    kind: TransferKind,
    /// The metadata that travels with it.
    meta: TransferMeta,
    /// Which round this transfer is part of, when it is part of one.
    ///
    /// ★ A field rather than a constant for the same reason `kind` became one: `request()` used to hardcode
    /// `sync_session_id: None`, so a bundle reached the other side as a round nobody could name — and the result the
    /// receiver is supposed to send back had nothing to reply to.
    sync_session_id: Option<synra_protocol::ids::SessionId>,
}

impl std::fmt::Debug for TransferSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The path is deliberately absent: it appears in log lines and a file name can be a person's.
        f.debug_struct("TransferSender")
            .field("transfer_id", &self.transfer_id)
            .field("byte_length", &self.byte_length)
            .field("blocks", &self.blocks.len())
            .field("digest", &self.digest.encoded())
            .finish()
    }
}

impl TransferSender {
    /// Opens a file and works out how to send it.
    ///
    /// # Why the digest is computed here, before any message is sent
    ///
    /// Because the `TransferRequest` carries it, and the request is what lets a receiver decide whether to accept the
    /// transfer at all. A digest computed while sending would mean the receiver had already committed to receiving an
    /// object whose integrity nobody had stated yet.
    ///
    /// # Errors
    ///
    /// [`TransferError::Read`] when the file cannot be read, and [`TransferError::ChunkSize`] for an unusable size.
    pub fn open(path: &Path, chunk_size: u32) -> Result<Self, TransferError> {
        let source = Source::open(path)?;
        Self::prepare(source, chunk_size, None, None)
    }

    /// Prepare the actual file selected by a user, without reopening a path or copying the file.
    /// The name is display metadata only. Scan at most the approved length and check cancellation
    /// between blocks. Pin the digest of each block before opening a socket.
    ///
    /// # Errors
    /// Rejects non-files, a changed size, oversized plans, interrupted scans and I/O errors.
    pub fn from_selection(
        file: std::fs::File,
        name: &str,
        expected_size: u64,
        plugin: synra_protocol::PluginId,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self, TransferError> {
        let source = Source::selected(file, name, expected_size)?;
        Self::prepare(
            source,
            super::DEFAULT_CHUNK_SIZE,
            Some(&cancelled),
            Some(plugin),
        )
    }

    fn prepare(
        mut source: Source,
        chunk_size: u32,
        cancelled: Option<&dyn Fn() -> bool>,
        plugin: Option<synra_protocol::PluginId>,
    ) -> Result<Self, TransferError> {
        let byte_length = source.len;
        let blocks = plan_blocks(byte_length, chunk_size)?;
        let digest = source.digest(&blocks, cancelled)?;
        let total = u32::try_from(blocks.len()).unwrap_or(u32::MAX);
        let file_name = source.name();
        Ok(Self {
            transfer_id: TransferId::new(),
            source,
            byte_length,
            chunk_size,
            digest,
            blocks,
            sent: ProgressBitmap::empty(total),
            kind: TransferKind::Attachment,
            meta: match plugin {
                Some(plugin_id) => TransferMeta::PluginFile {
                    plugin_id,
                    file_name,
                },
                None => TransferMeta::Attachment {
                    file_name,
                    mime_type: None,
                    context_id: None,
                },
            },
            sync_session_id: None,
        })
    }

    /// The request that proposes this transfer.
    ///
    /// Opens a plugin bundle to send to a peer.
    ///
    /// The bytes are the same bytes an attachment would carry — what differs is what the request *says* it is, and
    /// the receiver acts on that: a `PluginBundle` is what makes a bundle land as a bundle (the `bundle` field on
    /// `FinishedTransfer` decides it in the daemon) rather than as a file called `plugin-something.synra`.
    ///
    /// # Errors
    ///
    /// The same as [`TransferSender::open`]: the path cannot be read.
    pub fn open_bundle(
        path: &Path,
        chunk_size: u32,
        round: &crate::plugin_sync::SyncRound,
    ) -> Result<Self, TransferError> {
        let mut sender = Self::open(path, chunk_size)?;
        sender.kind = TransferKind::PluginBundle;
        sender.meta = TransferMeta::PluginBundle {
            plugin_id: round.plugin_id.clone(),
            version: round.version.clone(),
        };
        sender.sync_session_id = Some(round.session);
        Ok(sender)
    }

    pub(crate) const fn requires_approval(&self) -> bool {
        matches!(self.meta, TransferMeta::PluginFile { .. })
    }

    /// The request that announces this transfer to the other side.
    ///
    /// What it carries — the kind and the metadata — is what the receiver acts on: where the bytes go, what the file
    /// is called, and what it is.
    #[must_use]
    pub fn request(&self) -> TransferRequest {
        TransferRequest {
            wait_for_approval: self.requires_approval(),
            block_acks: false,
            transfer_id: self.transfer_id,
            kind: self.kind,
            byte_length: self.byte_length,
            chunk_size: self.chunk_size,
            digest: self.digest.as_sri().clone(),
            sync_session_id: self.sync_session_id,
            meta: self.meta.clone(),
        }
    }

    /// Identifies this transfer.
    #[must_use]
    pub const fn transfer_id(&self) -> TransferId {
        self.transfer_id
    }

    /// How the object is split.
    #[must_use]
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// The whole-object digest.
    #[must_use]
    pub const fn digest(&self) -> &ObjectDigest {
        &self.digest
    }

    /// Reads one block's bytes.
    ///
    /// # Errors
    ///
    /// [`TransferError::Read`] when the file cannot be read, and [`TransferError::BlockOutOfRange`] for an index past the
    /// end. Nothing is marked as sent: the caller decides when a block is on the wire, because only it knows whether the
    /// write succeeded.
    pub fn read_block(&self, index: u32) -> Result<Vec<u8>, TransferError> {
        let mut bytes = Vec::new();
        self.read_block_into(index, &mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn read_block_into(
        &self,
        index: u32,
        bytes: &mut Vec<u8>,
    ) -> Result<(), TransferError> {
        let block = self
            .blocks
            .get(usize::try_from(index).unwrap_or(usize::MAX))
            .ok_or(TransferError::BlockOutOfRange {
                index,
                total: u32::try_from(self.blocks.len()).unwrap_or(u32::MAX),
            })?;

        self.source.read_into(block, bytes)
    }

    /// Records that a block is on the wire.
    pub fn mark_sent(&mut self, index: u32) {
        self.sent.set(index);
    }

    /// Whether this side has already written a block to the link.
    ///
    /// # Why a sender needs to ask
    ///
    /// Because a receiver's report says which blocks it **lacks**, and the moment a report is sent, every block still in
    /// flight is one it lacks. Queueing those again puts a duplicate of each on the wire; the receiver absorbs it as
    /// already-held, reports the rest as still missing, and the queue never drains — a 5 MB file ran to the sender's
    /// 300-second deadline that way. So a block is queued only if it is reported missing **and** this side has not written
    /// it, and this is how the second half of that is asked.
    #[must_use]
    pub fn has_sent(&self, index: u32) -> bool {
        self.sent.contains(index)
    }

    /// Checks an acknowledgement without scanning individual blocks or allocating a missing list.
    pub(crate) fn acknowledges_only_sent(&self, bitmap: &ProgressBitmap) -> bool {
        bitmap.total_blocks() == self.sent.total_blocks()
            && bitmap
                .as_bytes()
                .iter()
                .zip(self.sent.as_bytes())
                .all(|(received, sent)| received & !sent == 0)
    }

    /// Every planned block except the tail has the same size. Use the validated bitmap to
    /// account for the tail, including when it is acknowledged before an earlier block.
    pub(crate) fn acknowledged_progress(
        &self,
        bitmap: &ProgressBitmap,
        blocks: u32,
    ) -> AcknowledgedProgress {
        let full_bytes = u64::from(blocks) * u64::from(self.chunk_size);
        let bytes = self
            .blocks
            .last()
            .filter(|tail| bitmap.contains(tail.index))
            .map_or(full_bytes, |tail| {
                full_bytes - u64::from(self.chunk_size - tail.len)
            });
        AcknowledgedProgress { bytes, blocks }
    }

    /// Replaces what this sender believes has arrived with what the receiver reported.
    ///
    /// # Why the receiver's word replaces this side's rather than being merged with it
    ///
    /// Because a block that was written to a socket is not a block that arrived. The sender's own record says "I sent it";
    /// the receiver's says "I have it", and only the second one means the transfer can finish. Merging would keep the
    /// sender's bit for a block that was lost, so it would never be re-sent and the transfer would hang — waiting for an
    /// acknowledgement of something the far end never received.
    pub fn adopt_acknowledged(&mut self, acknowledged: &ProgressBitmap) {
        // A report of a different size is not adopted: it describes a different transfer, and the caller checks the
        // identifier. Sizing it to the shorter of the two would silently drop blocks.
        if acknowledged.total_blocks() != self.sent.total_blocks() {
            return;
        }
        self.sent = acknowledged.clone();
    }

    /// Whether every block has been sent.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.sent.is_complete()
    }

    /// Which blocks have not been sent.
    #[must_use]
    pub fn outstanding(&self) -> Vec<u32> {
        self.sent.missing()
    }
}

#[cfg(test)]
mod tests;
