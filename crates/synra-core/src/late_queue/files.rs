//! Only regular files with our exact timestamp, process and sequence format
//! are queue records. A temporary file is never visible as a pending answer.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use tempfile::NamedTempFile;

use super::{Entry, MAX_ENTRIES};

// One envelope fits in a protocol frame. Allow space for the retry metadata.
pub(super) const LIMIT: u64 = synra_protocol::limits::MAX_FRAME_LEN as u64 + 1024;

// Listener threads open independent handles to the same profile. Serialize
// publication and pruning only. Never hold this lock across a network call.
static WRITERS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    timestamp: i64,
    process: u32,
    sequence: u64,
}

impl Key {
    fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_prefix("late-")?.strip_suffix(".json")?;
        let (prefix, sequence) = stem.rsplit_once('-')?;
        let (timestamp, process) = prefix.rsplit_once('-')?;
        let key = Self {
            timestamp: timestamp.parse().ok()?,
            process: process.parse().ok()?,
            sequence: sequence.parse().ok()?,
        };
        (format!("{}-{}-{}", key.timestamp, key.process, key.sequence) == stem).then_some(key)
    }
}

fn records(directory: &Path) -> io::Result<impl Iterator<Item = (Key, PathBuf)>> {
    if !directory.symlink_metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid queue directory",
        ));
    }
    Ok(fs::read_dir(directory)?.filter_map(|file| {
        let file = file.ok()?;
        let key = Key::parse(file.file_name().to_str()?)?;
        file.file_type().ok()?.is_file().then(|| (key, file.path()))
    }))
}

pub(super) fn paths(directory: &Path) -> impl Iterator<Item = PathBuf> {
    records(directory)
        .into_iter()
        .flatten()
        .map(|(_, path)| path)
}

fn stage(directory: &Path, entry: &Entry) -> io::Result<NamedTempFile> {
    let bytes = serde_json::to_vec(entry)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "oversized queued answer",
        ));
    }
    let mut temp = NamedTempFile::new_in(directory)?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_data()?;
    Ok(temp)
}

pub(super) fn insert(directory: &Path, name: &str, entry: &Entry) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    let _writer = WRITERS.lock();
    let mut existing: Vec<_> = records(directory)?.collect();
    stage(directory, entry)?.persist_noclobber(directory.join(name))?;
    // A failed write must leave every old answer intact. Reclaim space only
    // after publication, sorting numerically even across digit boundaries.
    let excess = existing.len().saturating_sub(MAX_ENTRIES - 1);
    if excess != 0 {
        existing.sort_unstable();
        for (_, path) in existing.into_iter().take(excess) {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

pub(super) fn replace(path: &Path, entry: &Entry) -> io::Result<()> {
    let _writer = WRITERS.lock();
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid queue entry",
        ));
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    stage(parent, entry)?.persist(path)?;
    Ok(())
}
