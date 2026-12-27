//! One rename keeps a disabled installation recoverable until SQLite commits.
//! Only the profile owner may run removal or recovery.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use synra_protocol::PluginId;
use synra_store::{SynraDb, sanitise_component};

use super::{directory, staging_root};
#[cfg(test)]
use crate::install::writing::faults::{self, Boundary};

const PREFIX: &str = "removing-";

fn slot(staging: &Path, id: &PluginId) -> PathBuf {
    staging.join(format!("{PREFIX}{}", sanitise_component(id.as_str())))
}

pub(super) fn owner(name: &str) -> Option<PluginId> {
    let (scope, name) = name.strip_prefix(PREFIX)?.split_once('+')?;
    PluginId::parse(&format!("@{scope}/{name}")).ok()
}

pub(in crate::install) fn pending(staging: &Path, id: &PluginId) -> bool {
    !matches!(slot(staging, id).symlink_metadata(),
        Err(error) if error.kind() == io::ErrorKind::NotFound)
}

// Removal and its crash recovery need only the owner. Retired actions can
// make the full manifest unreadable even though the installed ID is intact.
fn check_removal_owner(directory: &Path, id: &PluginId) -> io::Result<()> {
    #[derive(serde::Deserialize)]
    struct Owner {
        id: PluginId,
    }

    let text = crate::install::read_document(directory.join("manifest.json"))?;
    // Serde also accepts positional arrays for structs. Require a named ID
    // in a JSON object and let the derived reader reject duplicate IDs.
    if !text.trim_start().starts_with('{') {
        return Err(io::Error::other("expected a manifest object"));
    }
    let owner: Owner = serde_json::from_str(&text).map_err(io::Error::other)?;
    if owner.id != *id {
        return Err(io::Error::other("unexpected package in removal directory"));
    }
    Ok(())
}

/// The database removal committed. A remaining directory may need cleanup on restart.
#[derive(Debug)]
#[must_use]
pub struct Uninstalled {
    /// An I/O failure after commit must not be reported as a failed database change.
    pub cleanup_error: Option<io::Error>,
}

/// Remove a disabled plugin under the exclusive profile lease and management queue.
/// The package is moved outside discovery before removing the database record.
///
/// # Errors
/// Refuses enabled plugins, unsafe directories and unresolved staging conflicts.
/// On a database failure, restores the previous directory or leaves it for recovery.
pub fn uninstall_disabled(
    db: &mut SynraDb,
    plugins: &Path,
    id: &PluginId,
) -> io::Result<Uninstalled> {
    let authority = db
        .plugin_authority(id.as_str())
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("plugin is not installed"))?;
    if authority.enabled {
        return Err(io::Error::other("disable the plugin before uninstalling"));
    }
    let staging = staging_root(plugins);
    if !directory(&staging)? {
        fs::create_dir(&staging)?;
    }
    if pending(&staging, id) || directory(&super::backup_path(&staging, id.as_str()))? {
        return Err(io::Error::other("an earlier plugin change needs recovery"));
    }
    let target = plugins.join(sanitise_component(id.as_str()));
    let removed = slot(&staging, id);
    let moved = directory(plugins)? && directory(&target)?;
    if moved {
        check_removal_owner(&target, id)?;
        fs::rename(&target, &removed)?;
        #[cfg(test)]
        faults::checkpoint(Boundary::RemovalStaged);
    }
    let result = db.remove_plugin(id.as_str()).map_err(io::Error::other);
    if !matches!(result, Ok(true)) {
        if moved {
            restore(&removed, &target)?;
        }
        result?;
        return Err(io::Error::other("plugin is no longer installed"));
    }
    #[cfg(test)]
    faults::checkpoint(Boundary::RemovalCommitted);
    let cleanup_error = if moved {
        synra_store::remove_tree(&staging, &removed)
            .err()
            .map(io::Error::other)
    } else {
        None
    };
    Ok(Uninstalled { cleanup_error })
}

fn restore(removed: &Path, target: &Path) -> io::Result<()> {
    if directory(target)? {
        return Err(io::Error::other(
            "refusing to overwrite an existing installation",
        ));
    }
    fs::rename(removed, target)
}

pub(super) fn recover(
    db: &SynraDb,
    plugins: &Path,
    staging: &Path,
    id: &PluginId,
) -> io::Result<()> {
    let removed = slot(staging, id);
    if !directory(&removed)? {
        return Ok(());
    }
    check_removal_owner(&removed, id)?;
    if db
        .plugin_is_installed(id.as_str())
        .map_err(io::Error::other)?
    {
        let target = plugins.join(sanitise_component(id.as_str()));
        restore(&removed, &target)
    } else {
        synra_store::remove_tree(staging, &removed).map_err(io::Error::other)
    }
}
