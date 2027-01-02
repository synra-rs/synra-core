//! Read actual ZIP metadata and bytes through the same policy used for expansion.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;

use super::{ArchiveLimits, ArtifactError, Entry, EntryKind, Expansion, UnpackError, plan};

mod directory;

pub(super) struct Archive<R: Read + Seek> {
    zip: zip::ZipArchive<R>,
    pub(super) expansion: Expansion,
}

impl Archive<std::io::Cursor<Vec<u8>>> {
    pub(super) fn open(
        path: &Path,
        limits: ArchiveLimits,
        encoded_limit: u64,
        verify: impl FnOnce(&[u8]) -> bool,
    ) -> Result<Self, UnpackError> {
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "archive must be a regular file",
            )
            .into());
        }
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "opened archive is not a regular file",
            )
            .into());
        }
        let size = file.metadata()?.len();
        if size > encoded_limit {
            return Err(ArtifactError::TooLarge {
                found: size,
                limit: encoded_limit,
            }
            .into());
        }
        // Preflight and the foreign decoder must inspect identical bytes. File metadata
        // and a shared file descriptor do not prevent a writer from replacing ZIP64 counts.
        let mut bytes = Vec::new();
        file.take(encoded_limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let observed = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if observed > encoded_limit {
            return Err(ArtifactError::TooLarge {
                found: observed,
                limit: encoded_limit,
            }
            .into());
        }
        if !verify(&bytes) {
            return Err(UnpackError::Integrity);
        }
        Self::new(std::io::Cursor::new(bytes), observed, limits, encoded_limit)
    }
}

impl<R: Read + Seek> Archive<R> {
    fn new(
        mut file: R,
        size: u64,
        limits: ArchiveLimits,
        encoded_limit: u64,
    ) -> Result<Self, UnpackError> {
        let limit = encoded_limit;
        if size > limit {
            return Err(ArtifactError::TooLarge { found: size, limit }.into());
        }
        let count = directory::check(&mut file, size, limits)?;
        let mut zip = zip::ZipArchive::new(file)?;
        // The ZIP reader indexes by decoded name and silently collapses duplicates.
        if zip.len() != count {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "duplicate ZIP entry names",
            )
            .into());
        }
        if zip.len() > limits.max_entries {
            return Err(ArtifactError::TooManyFiles {
                found: zip.len(),
                limit: limits.max_entries,
            }
            .into());
        }
        let mut entries = Vec::with_capacity(zip.len());
        for index in 0..zip.len() {
            let file = zip.by_index(index)?;
            entries.push(Entry {
                path: file.name().to_owned(),
                kind: kind(file.unix_mode(), file.is_dir()),
                size: file.size(),
                compressed: Some(file.compressed_size()),
            });
        }
        let expansion = plan(&entries, limits)?;
        Ok(Self { zip, expansion })
    }

    pub(super) fn copy(&mut self, index: usize, sink: &mut impl Write) -> Result<(), UnpackError> {
        let expected =
            self.expansion.entries.get(index).ok_or_else(|| {
                std::io::Error::other("ZIP entry is absent from its validated plan")
            })?;
        let file = self.zip.by_index(index)?;
        let size = std::io::copy(&mut file.take(expected.size.saturating_add(1)), sink)?;
        if size != expected.size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "{} expanded to {size} bytes, expected {}",
                    expected.path, expected.size
                ),
            )
            .into());
        }
        Ok(())
    }
}

fn kind(mode: Option<u32>, directory: bool) -> EntryKind {
    match mode.unwrap_or(0) & 0o170_000 {
        0 | 0o040_000 if directory => EntryKind::Directory,
        0 | 0o100_000 if !directory => EntryKind::File,
        0o120_000 => EntryKind::Symlink,
        _ => EntryKind::Other,
    }
}

#[cfg(test)]
mod tests;
