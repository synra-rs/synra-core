//! Test-only interruption points. A child stalls after a real filesystem or SQLite
//! operation so the parent can kill it before destructors or rollback handlers run.
use std::{cell::Cell, fs, io, path::PathBuf, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::install) enum Boundary {
    Backup,
    Published,
    Committed,
    RemovalStaged,
    RemovalCommitted,
}

thread_local! {
    static STOP: Cell<Option<Boundary>> = const { Cell::new(None) };
    static FAIL: Cell<Option<io::ErrorKind>> = const { Cell::new(None) };
}

pub(in crate::install) fn stop_at(point: Boundary) {
    STOP.set(Some(point));
}

pub(in crate::install) fn checkpoint(point: Boundary) {
    if STOP.get() == Some(point) {
        fs::write("interrupted", []).expect("notify parent");
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(2);
    }
}

pub(in crate::install) fn fail_next_write(error: io::ErrorKind) {
    FAIL.set(Some(error));
}

pub(super) fn write_file(target: PathBuf, bytes: &[u8]) -> io::Result<()> {
    match FAIL.take() {
        Some(io::ErrorKind::StorageFull) => {
            // Reproduce the incomplete file a short write leaves behind.
            fs::write(target, bytes.get(..1).unwrap_or_default())?;
            Err(io::ErrorKind::StorageFull.into())
        }
        Some(kind) => Err(kind.into()),
        None => fs::write(target, bytes),
    }
}
