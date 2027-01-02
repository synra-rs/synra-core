//! The `.synrabackup` container: a zip of the database, its configuration, and what was installed.
//!
//! # Why a container rather than just the database file
//!
//! Because a database restore answers "what did this device know", and the two questions a user asks next are "what was
//! switched on" and "what do I reinstall". The database carries both, but a backup that a person can open and read — a
//! config file and a plugin list in plain JSON — is one they can inspect before trusting it with a restore.
//!
//! # Why the database inside is a `VACUUM INTO` copy
//!
//! For the same reason [`SynraDb::backup_to`](super::SynraDb::backup_to) exists: a live database has a write-ahead log,
//! and copying the main file produces a database that may not open. The copy inside the container is the same consistent
//! artifact `synra db backup` writes, not a second, weaker mechanism.
//!
//! # What importing does **not** do
//!
//! It does not reinstall plugins. The artifacts are deliberately not in the backup (the design says they come from the
//! registry), so the import answers with the list that needs reinstalling and leaves the decision to the user.

use std::io::Read;
use std::path::{Path, PathBuf};

use zip::ZipArchive;
use zip::result::ZipError;

use crate::db::Health;
use crate::sqlite::{DbError, SynraDb, restore_from};

/// The marker in `manifest.json` that says this is one of ours.
pub const FORMAT: &str = "synra.backup";

/// The container version this build writes and the only one it reads.
///
/// # Why reading an older version is refused rather than migrated
///
/// Because there is no older version yet. A version check that quietly accepted "whatever" would be a promise the first
/// real format change would break; refusing an unknown version is the answer that stays true.
pub const VERSION: u32 = 1;

/// The entries every container has.
pub const ENTRIES: [&str; 4] = [
    "manifest.json",
    "config.json",
    "plugins-manifest.json",
    "kernel.db",
];

mod types;

pub use types::{BackupError, BackupManifest, BackupSummary, ImportedBackup, PluginEntry};

// ★ Conversions are private helpers rather than `From` impls: a public error enum that converts `std::io::Error` or
// `serde_json::Error` makes this crate's public surface a promise about those crates' versions. What a caller acts on
// is the variant.

fn io_error(error: std::io::Error) -> BackupError {
    BackupError::Io {
        detail: error.to_string(),
    }
}

mod export;
pub use export::export_backup;

/// Reads a container and replaces `database` with the copy inside it.
///
/// The database is validated by [`restore_from`]: sound, readable, and not from a newer schema. The plugin list is returned
/// rather than acted on — the artifacts are not in the container, so reinstalling is the user's next decision.
///
/// # Errors
///
/// [`BackupError`] when the container is not a backup, is a version this build does not read, is malformed, or when the
/// database it holds cannot be restored.
pub fn import_backup(archive: &Path, database: &Path) -> Result<ImportedBackup, BackupError> {
    let file = std::fs::File::open(archive).map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    let mut zip = ZipArchive::new(file)?;
    let _manifest = read_manifest(&mut zip)?;
    let plugins = read_plugins(&mut zip)?;

    // Extract beside the live database: `restore_from` renames the current one in the same directory, and a temporary file
    // on another volume would have to be copied rather than renamed.
    let extracted = temp_sibling(database, "importing");
    let _ = std::fs::remove_file(&extracted);
    let result = extract_kernel(&mut zip, &extracted)
        .and_then(|()| restore_from(&extracted, database).map_err(BackupError::Store));
    let _ = std::fs::remove_file(&extracted);
    let report = result?;
    Ok(ImportedBackup {
        plugins,
        previous: report.previous,
    })
}

/// The plugins a container lists, without restoring anything.
///
/// # Why a caller needs this
///
/// Because the restore flow's last step is "reinstall these", and reinstalling is a **separate act against a running
/// kernel** — the import itself requires the kernel to be stopped. A command that reinstalls reads the list here and
/// sends one install per source; reading it must not touch the database it is about to leave alone.
///
/// # Errors
///
/// [`BackupError`] when the file is not a container, is a version this build does not read, or its plugin list is
/// malformed.
pub fn plugins_in_backup(archive: &Path) -> Result<Vec<PluginEntry>, BackupError> {
    let file = std::fs::File::open(archive).map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    let mut zip = ZipArchive::new(file)?;
    let _manifest = read_manifest(&mut zip)?;
    read_plugins(&mut zip)
}

/// The manifest, checked for format and version.
fn read_manifest(zip: &mut ZipArchive<std::fs::File>) -> Result<BackupManifest, BackupError> {
    let manifest: BackupManifest = serde_json::from_slice(&read_entry(zip, "manifest.json")?)
        .map_err(|error| BackupError::Json {
            detail: error.to_string(),
        })?;
    if manifest.format != FORMAT {
        return Err(BackupError::Format(manifest.format));
    }
    if manifest.version != VERSION {
        return Err(BackupError::UnsupportedVersion {
            found: manifest.version,
            expected: VERSION,
        });
    }
    Ok(manifest)
}

/// The plugin list a container carries.
fn read_plugins(zip: &mut ZipArchive<std::fs::File>) -> Result<Vec<PluginEntry>, BackupError> {
    serde_json::from_slice(&read_entry(zip, "plugins-manifest.json")?).map_err(|error| {
        BackupError::Json {
            detail: error.to_string(),
        }
    })
}

/// Copies `kernel.db` out of the archive, then checks it is a sound database before anything replaces the live one.
fn extract_kernel(zip: &mut ZipArchive<std::fs::File>, path: &Path) -> Result<(), BackupError> {
    {
        let mut entry = zip.by_name("kernel.db").map_err(|error| match error {
            ZipError::FileNotFound => BackupError::Missing("kernel.db"),
            other => BackupError::Zip(other),
        })?;
        let mut out = std::fs::File::create(path).map_err(|error| BackupError::Io {
            detail: error.to_string(),
        })?;
        std::io::copy(&mut entry, &mut out).map_err(|error| BackupError::Io {
            detail: error.to_string(),
        })?;
    }
    // `restore_from` opens the file read-only and runs the integrity check, so this is where a damaged database inside a
    // valid container is caught — before the rename, as always.
    let checked = SynraDb::open_read_only(path)?;
    match checked.health()? {
        Health::Sound => Ok(()),
        other => Err(BackupError::Store(DbError::Statement {
            why: format!("the database inside the backup is not sound ({other:?})"),
        })),
    }
}

/// One entry's bytes, naming a missing entry as such rather than as a corrupt zip.
fn read_entry(
    zip: &mut ZipArchive<std::fs::File>,
    name: &'static str,
) -> Result<Vec<u8>, BackupError> {
    let mut entry = zip.by_name(name).map_err(|error| match error {
        ZipError::FileNotFound => BackupError::Missing(name),
        other => BackupError::Zip(other),
    })?;
    let mut bytes = Vec::new();
    entry
        .read_to_end(&mut bytes)
        .map_err(|error| BackupError::Io {
            detail: error.to_string(),
        })?;
    Ok(bytes)
}

/// A path beside `path` with a suffix, so the temporary file lives in the same directory.
fn temp_sibling(path: &Path, suffix: &str) -> PathBuf {
    let name = path.file_name().map_or_else(
        || "synra-backup".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    path.with_file_name(format!("{name}.{suffix}.tmp"))
}

#[cfg(test)]
mod tests;
