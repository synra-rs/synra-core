use std::path::{Path, PathBuf};

use synra_plugin_api::Manifest;

use super::InstallRefusal;

/// Package only the manifest, its Wasm component and optional signature.
/// Never include local files, unrelated archives or the destination itself.
///
/// # Errors
/// Refuses invalid manifests and leaves any previous archive intact on failure.
pub fn package_directory(source: &Path, archive: &Path) -> Result<(), InstallRefusal> {
    let failure = |error: std::io::Error| InstallRefusal::new("archive", error.to_string());
    let text = super::read_document(source.join("manifest.json")).map_err(failure)?;
    let manifest = Manifest::from_json(&text)
        .map_err(|error| InstallRefusal::new("manifest", error.to_string()))?;
    let wasm = manifest
        .runtime
        .headless
        .ok_or_else(|| InstallRefusal::new("runtime", "missing Wasm component"))?;
    let signed = source
        .join("signature.json")
        .try_exists()
        .map_err(failure)?;
    check_archive_target(source, archive, &wasm.artifact).map_err(failure)?;
    let parent = archive
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(failure)?;
    crate::plugin::package_native(source, temp.as_file_mut(), &wasm.artifact, signed)
        .map_err(|error| InstallRefusal::new("archive", error))?;
    temp.persist(archive)
        .map_err(|error| failure(error.error))?;
    Ok(())
}

/// Protect package inputs and local metadata when publishing either archive format.
///
/// # Errors
/// Rejects unsafe artifact paths, I/O errors and destinations aliasing package files.
pub fn check_archive_target(source: &Path, archive: &Path, artifact: &str) -> std::io::Result<()> {
    if !is_artifact_path(artifact) {
        return Err(std::io::Error::other("invalid component path"));
    }
    if archive.try_exists()? {
        let destination = archive.canonicalize()?;
        for name in ["manifest.json", artifact, "signature.json", "source.json"] {
            let input = source.join(name);
            if input.try_exists()? && input.canonicalize()? == destination {
                return Err(std::io::Error::other(
                    "destination would replace a package input",
                ));
            }
        }
    }
    Ok(())
}

/// Removes what an unpack wrote, without a recursive delete.
///
/// The same rule as [`discard`]: a recursive delete turns a path mistake into somebody's lost files. The list is known —
/// the unpacker returned it — so each file is removed, then the now-empty directories deepest first. A directory holding
/// something this module did not write is left, and the caller does not care.
pub(crate) fn discard_unpacked(directory: &Path, written: &[PathBuf]) {
    for path in written.iter().rev() {
        let _ = std::fs::remove_file(path);
    }
    let mut parents: Vec<PathBuf> = written
        .iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect();
    parents.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    parents.dedup();
    for parent in parents {
        if parent.starts_with(directory) {
            let _ = std::fs::remove_dir(&parent);
        }
    }
    let _ = std::fs::remove_dir(directory);
}

/// Component files declared by a native package.
pub fn artifact_names(manifest: &Manifest) -> Vec<String> {
    manifest
        .runtime
        .headless
        .iter()
        .map(|runtime| runtime.artifact.clone())
        .collect()
}

/// A portable relative artifact path that cannot shadow package metadata or reserved directories.
pub(crate) fn is_artifact_path(name: &str) -> bool {
    synra_plugin_ui::artifact::check_package_artifact_path(name).is_ok()
}

/// Remove known files and empty parents without touching unrelated contents.
pub(crate) fn discard(directory: &Path, files: &[(String, Vec<u8>)]) {
    for (name, _) in files {
        let path = directory.join(name);
        let _ = std::fs::remove_file(&path);
        let mut parent = path.parent();
        while let Some(path) =
            parent.filter(|path| *path != directory && path.starts_with(directory))
        {
            let _ = std::fs::remove_dir(path);
            parent = path.parent();
        }
    }
    let _ = std::fs::remove_dir(directory);
}
