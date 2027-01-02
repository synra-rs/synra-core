use std::io::Write;
use std::path::Path;

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::{
    BackupError, BackupManifest, BackupSummary, ENTRIES, FORMAT, PluginEntry, SynraDb, VERSION,
};

/// Writes a container of `db` to `destination`, which must not exist.
///
/// # Errors
///
/// [`BackupError::DestinationExists`] when the file is already there — the caller is usually a user making a backup before
/// something risky, and this code cannot know whether the file there is the one they meant to keep. Every other variant
/// names the step that failed.
pub fn export_backup(
    db: &SynraDb,
    plugins_dir: &Path,
    destination: &Path,
    created_ms: i64,
) -> Result<BackupSummary, BackupError> {
    if destination.exists() {
        return Err(BackupError::DestinationExists(destination.to_path_buf()));
    }

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let scratch = tempfile::tempdir_in(parent).map_err(super::io_error)?;
    let mut archive = tempfile::NamedTempFile::new_in(parent).map_err(super::io_error)?;
    let summary = write_container(
        db,
        plugins_dir,
        archive.as_file_mut(),
        &scratch.path().join("kernel.db"),
        created_ms,
    )?;
    // The destination can appear while the snapshot is being written. Only publish a
    // complete file, and let the temporary owners clean up exclusively their own files.
    archive.persist_noclobber(destination).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            BackupError::DestinationExists(destination.to_owned())
        } else {
            super::io_error(error.error)
        }
    })?;
    Ok(summary)
}

/// The bytes of the container: manifest, configuration, plugin list, database.
fn write_container(
    db: &SynraDb,
    plugins_dir: &Path,
    file: &mut std::fs::File,
    kernel: &Path,
    created_ms: i64,
) -> Result<BackupSummary, BackupError> {
    db.backup_to(kernel)?;
    let plugins: Vec<PluginEntry> = db
        .plugins()?
        .into_iter()
        .map(|row| PluginEntry {
            // A version that cannot be read is not a reason to fail the whole backup: the list is about reinstalling, and
            // `None` says "the store did not know", which is true.
            version: db
                .active_plugin_version(&row.plugin_id)
                .ok()
                .flatten()
                .map(|(version, _)| version),
            source: source_of(plugins_dir, &row.plugin_id),
            // The grants are read per plugin, and an unreadable set is exported as empty rather than failing the backup:
            // the container still carries everything needed to reinstall, and an empty list says "the store did not
            // know", which is true.
            grants: db
                .plugin_grants(&row.plugin_id)
                .map(|grants| {
                    grants
                        .into_iter()
                        .filter(|grant| grant.granted)
                        .map(|grant| grant.capability)
                        .collect()
                })
                .unwrap_or_default(),
            enabled: row.enabled,
            plugin_id: row.plugin_id,
        })
        .collect();
    let manifest = BackupManifest {
        format: FORMAT.to_owned(),
        version: VERSION,
        created_ms,
        includes: ENTRIES.iter().map(|name| (*name).to_owned()).collect(),
    };
    let config = config_document(db)?;

    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file("manifest.json", options)?;
    zip.write_all(
        &serde_json::to_vec_pretty(&manifest).map_err(|error| BackupError::Json {
            detail: error.to_string(),
        })?,
    )
    .map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    zip.start_file("config.json", options)?;
    zip.write_all(
        &serde_json::to_vec_pretty(&config).map_err(|error| BackupError::Json {
            detail: error.to_string(),
        })?,
    )
    .map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    zip.start_file("plugins-manifest.json", options)?;
    zip.write_all(
        &serde_json::to_vec_pretty(&plugins).map_err(|error| BackupError::Json {
            detail: error.to_string(),
        })?,
    )
    .map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    zip.start_file("kernel.db", options)?;
    let mut database = std::fs::File::open(kernel).map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    std::io::copy(&mut database, &mut zip).map_err(|error| BackupError::Io {
        detail: error.to_string(),
    })?;
    let file = zip.finish()?;
    file.sync_all().map_err(super::io_error)?;

    Ok(BackupSummary {
        plugins: plugins.len(),
        bytes: file.metadata().map_err(super::io_error)?.len(),
    })
}

/// What an install recorded about where its package came from, when the note is there.
///
/// A note that cannot be read is `None` rather than an error: the plugin is installed either way, and a backup that refused
/// to be written because one metadata file was damaged would be turning a diagnostic into a blocker.
fn source_of(plugins_dir: &Path, plugin_id: &str) -> Option<String> {
    let component = crate::sanitise_component(plugin_id);
    let text = std::fs::read_to_string(plugins_dir.join(component).join("source.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value
        .get("path")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}

/// The configuration as a JSON object, one key per dotted path.
fn config_document(db: &SynraDb) -> Result<serde_json::Value, BackupError> {
    let mut document = serde_json::Map::new();
    for row in db.config()? {
        // The store writes JSON text, but a row edited by hand is still a row a backup should carry: unparseable text is
        // exported as a string rather than failing the export, which would make a damaged setting block every backup.
        let value = serde_json::from_str(&row.value)
            .unwrap_or_else(|_| serde_json::Value::String(row.value.clone()));
        document.insert(row.key, value);
    }
    Ok(serde_json::Value::Object(document))
}
