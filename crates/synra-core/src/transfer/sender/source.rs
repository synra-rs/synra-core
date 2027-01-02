//! Hold the original descriptor through all reads, including repairs. Path replacement
//! cannot redirect an accepted file. Selected files also reject in-place edits per block.
use std::{
    fs::File,
    io::{Read as _, Seek as _, SeekFrom},
    path::{Path, PathBuf},
};

use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

use super::{Block, ObjectDigest, TransferError};
use crate::transfer::{DEFAULT_CHUNK_SIZE, block_count};

pub(super) struct Source {
    file: Mutex<File>,
    label: PathBuf,
    pub(super) len: u64,
    checks: Option<Vec<[u8; 32]>>,
}

fn failure(path: &Path, why: &(impl ToString + ?Sized)) -> TransferError {
    TransferError::Read {
        path: path.to_owned(),
        why: why.to_string(),
    }
}

impl Source {
    pub(super) fn open(path: &Path) -> Result<Self, TransferError> {
        let file = File::open(path).map_err(|e| failure(path, &e))?;
        Self::new(file, path)
    }

    fn new(file: File, label: &Path) -> Result<Self, TransferError> {
        let meta = file.metadata().map_err(|e| failure(label, &e))?;
        if !meta.is_file() {
            return Err(failure(label, "expected a regular file"));
        }
        Ok(Self {
            file: Mutex::new(file),
            label: label.to_owned(),
            len: meta.len(),
            checks: None,
        })
    }

    pub(super) fn selected(
        file: File,
        name: &str,
        expected_size: u64,
    ) -> Result<Self, TransferError> {
        let label = Path::new(name);
        if label.file_name().is_none_or(|base| base != name) || name.contains(['/', '\\']) {
            return Err(failure(Path::new("selection"), "expected a display name"));
        }
        let source = Self::new(file, label)?;
        if source.len != expected_size || block_count(expected_size, DEFAULT_CHUNK_SIZE).is_err() {
            return Err(failure(label, "invalid selected file length"));
        }
        Ok(source)
    }

    pub(super) fn name(&self) -> String {
        self.label.file_name().map_or_else(
            || "file".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    }

    pub(super) fn digest(
        &mut self,
        blocks: &[Block],
        cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<ObjectDigest, TransferError> {
        let file = self.file.get_mut();
        let label = &self.label;
        let Some(cancelled) = cancelled else {
            return ObjectDigest::of_reader(label, file);
        };
        file.rewind().map_err(|e| failure(label, &e))?;
        let mut checks = Vec::with_capacity(blocks.len());
        let mut hasher = Sha256::new();
        let mut buffer = Vec::with_capacity(DEFAULT_CHUNK_SIZE as usize);
        for block in blocks {
            if cancelled() {
                return Err(failure(label, "selection cancelled"));
            }
            buffer.resize(block.len as usize, 0);
            file.read_exact(&mut buffer)
                .map_err(|e| failure(label, &e))?;
            hasher.update(&buffer);
            checks.push(Sha256::digest(&buffer).into());
        }
        self.checks = Some(checks);
        Ok(ObjectDigest::from_hasher(hasher))
    }

    pub(super) fn read_into(
        &self,
        block: &Block,
        bytes: &mut Vec<u8>,
    ) -> Result<(), TransferError> {
        bytes.resize(block.len as usize, 0);
        {
            let mut file = self.file.lock();
            file.seek(SeekFrom::Start(block.offset))
                .and_then(|_| file.read_exact(bytes))
                .map_err(|e| failure(&self.label, &e))?;
        }
        if let Some(checks) = &self.checks {
            let hash: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
            if checks.get(block.index as usize) != Some(&hash) {
                return Err(failure(&self.label, "selected file changed"));
            }
        }
        Ok(())
    }
}
