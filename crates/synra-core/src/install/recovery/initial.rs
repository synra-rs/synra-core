//! An initial installation has no previous directory. Keep its reviewed
//! manifest outside discovery until the directory and DB row agree.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use synra_plugin_api::Manifest;
use synra_store::SynraDb;

use super::{directory, quarantine, staging_root};
use crate::install::read_document;

pub(super) const PREFIX: &str = "install-";

fn marker(staging: &Path, id: &str) -> PathBuf {
    let name = synra_store::sanitise_component(id);
    staging.join(format!("{PREFIX}{name}.json"))
}

pub(crate) fn install_pending(plugins: &Path, id: &str) -> bool {
    !matches!(marker(&staging_root(plugins), id).symlink_metadata(),
        Err(error) if error.kind() == io::ErrorKind::NotFound)
}

pub(in crate::install) fn begin(staging: &Path, id: &str, manifest: &str) -> io::Result<PathBuf> {
    let path = marker(staging, id);
    let mut file = tempfile::NamedTempFile::new_in(staging)?;
    file.write_all(manifest.as_bytes())?;
    file.persist_noclobber(&path)?;
    Ok(path)
}

pub(super) fn reconcile(
    db: &SynraDb,
    plugins: &Path,
    staging: &Path,
    path: &Path,
) -> io::Result<()> {
    let text = read_document(path)?;
    let manifest = Manifest::from_json(&text).map_err(io::Error::other)?;
    let id = manifest.id.as_str();
    if marker(staging, id) != path {
        return Err(io::Error::other("unexpected installation marker"));
    }
    let target = plugins.join(synra_store::sanitise_component(id));
    if !db.plugin_is_installed(id).map_err(io::Error::other)? && directory(&target)? {
        // Never move an unrelated directory that happens to share the name.
        if read_document(target.join("manifest.json"))? != text {
            return Err(io::Error::other(
                "interrupted installation no longer matches",
            ));
        }
        quarantine(staging, &target)?;
    }
    fs::remove_file(path)
}
