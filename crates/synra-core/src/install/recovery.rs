//! Reconcile a replacement interrupted between filesystem renames and SQLite commit.
//! Run under the profile lease before discovery, activation or further management.
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use synra_plugin_api::Manifest;
use synra_protocol::PluginId;
use synra_store::SynraDb;

pub(super) fn staging_root(plugins: &Path) -> PathBuf {
    plugins.parent().unwrap_or(plugins).join(".install-staging")
}

pub(super) fn backup_path(staging: &Path, id: &str) -> PathBuf {
    staging.join(format!("previous-{}", id.replace(['/', '\\'], "_")))
}

fn directory(path: &Path) -> io::Result<bool> {
    let metadata = match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("linked plugin directory"));
        }
    }
    if !metadata.is_dir() {
        return Err(io::Error::other("expected a regular plugin directory"));
    }
    Ok(true)
}

/// Restore only installations still owned by the database. Errors for individual
/// packages are returned separately so unaffected plugins may start normally.
/// The caller must hold exclusive access to the profile during this pass.
///
/// # Errors
/// Returns an I/O error if the staging area or installed list cannot be examined.
pub fn recover_replacements(db: &SynraDb, plugins: &Path) -> io::Result<Vec<(PluginId, String)>> {
    let mut issues = Vec::new();
    let staging = staging_root(plugins);
    if !directory(&staging)? || !directory(plugins)? {
        return Ok(issues);
    }
    let mut pending = false;
    for entry in fs::read_dir(&staging)? {
        if entry?
            .file_name()
            .to_string_lossy()
            .starts_with("previous-")
        {
            pending = true;
            break;
        }
    }
    if !pending {
        return Ok(issues);
    }
    for row in db.plugins().map_err(io::Error::other)? {
        let id = PluginId::try_from(row.plugin_id).map_err(io::Error::other)?;
        if let Err(error) = recover_one(db, plugins, &staging, &id) {
            issues.push((id, error.to_string()));
        }
    }
    Ok(issues)
}

fn check_owner(directory: &Path, id: &PluginId) -> io::Result<()> {
    let text = super::read_document(directory.join("manifest.json"))?;
    let manifest = Manifest::from_json(&text).map_err(io::Error::other)?;
    if manifest.id != *id {
        return Err(io::Error::other(
            "unexpected package in replacement directory",
        ));
    }
    Ok(())
}

fn recover_one(db: &SynraDb, plugins: &Path, staging: &Path, id: &PluginId) -> io::Result<()> {
    let backup = backup_path(staging, id.as_str());
    if !directory(&backup)? {
        return Ok(());
    }
    check_owner(&backup, id)?;
    let record = db
        .plugin_activation(id.as_str())
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("missing committed version"))?;
    let committed = |dir: &Path| {
        crate::plugin::committed_bytes(dir, &record.manifest, &record.version)
            .map(drop)
            .map_err(io::Error::other)
    };
    let target = plugins.join(synra_store::sanitise_component(id.as_str()));
    let present = directory(&target)?;
    if present {
        check_owner(&target, id)?;
        if committed(&target).is_ok() {
            // The new record landed before shutdown. Never downgrade it.
            return synra_store::remove_tree(staging, &backup).map_err(io::Error::other);
        }
    }
    committed(&backup)?;
    if present {
        // Preserve unexpected bytes outside discovery. If restoring fails or is
        // interrupted, the untouched backup is still available for another pass.
        let quarantine = tempfile::Builder::new()
            .prefix("uncommitted-")
            .tempdir_in(staging)?
            .keep();
        fs::rename(&target, quarantine.join("package"))?;
    }
    fs::rename(backup, target)
}
