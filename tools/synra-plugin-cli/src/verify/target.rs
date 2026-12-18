//! Bounded reads of the artifacts named by the manifest.

use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use synra_plugin_api::Manifest;

use super::component::{ComponentInfo, inspect};
use super::limits::{MAX_MANIFEST_BYTES, MAX_WASM_BYTES};

/// Facts read from a plugin directory, preserving read and validation failures.
#[derive(Debug, Clone)]
pub struct Target {
    /// The bounded manifest text or its read failure.
    pub manifest_json: Result<String, String>,
    /// Validated actual component metadata or a named read/validation failure.
    pub wasm: Result<ComponentInfo, String>,
}

impl Target {
    /// Reads the manifest and its declared artifacts without executing guest code.
    #[must_use]
    pub fn read(directory: &Path) -> Self {
        let manifest_json = read_manifest(directory);
        let manifest = manifest_json
            .as_ref()
            .ok()
            .and_then(|text| Manifest::from_json(text).ok());
        let wasm = manifest
            .as_ref()
            .and_then(|manifest| manifest.runtime.headless.as_ref())
            .ok_or_else(|| "no headless component is declared in a readable manifest".to_owned())
            .and_then(|headless| read_component(directory, &headless.artifact))
            .and_then(|bytes| inspect(&bytes));
        Self {
            manifest_json,
            wasm,
        }
    }
}

fn contained(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let path = Path::new(relative);
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(format!(
            "{relative:?} must be a relative artifact path without traversal"
        ));
    }
    let root =
        std::fs::canonicalize(root).map_err(|error| format!("{}: {error}", root.display()))?;
    let resolved =
        std::fs::canonicalize(root.join(path)).map_err(|error| format!("{relative}: {error}"))?;
    if !resolved.starts_with(&root) || resolved == root {
        return Err(format!("{relative:?} resolves outside its artifact root"));
    }
    Ok(resolved)
}

pub(crate) fn open_file(
    root: &Path,
    relative: &str,
    limit: u64,
) -> Result<(std::fs::File, u64), String> {
    let path = contained(root, relative)?;
    let kind = std::fs::metadata(&path).map_err(|error| format!("{relative}: {error}"))?;
    if !kind.is_file() {
        return Err(format!("{relative} is not a regular file"));
    }
    let file = std::fs::File::open(&path).map_err(|error| format!("{relative}: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{relative}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("{relative} is not a regular file"));
    }
    if metadata.len() > limit {
        return Err(format!(
            "{relative} is {} bytes, over the {limit}-byte limit",
            metadata.len()
        ));
    }
    Ok((file, metadata.len()))
}

pub(crate) fn read_file(root: &Path, relative: &str, limit: u64) -> Result<Vec<u8>, String> {
    let (file, size) = open_file(root, relative, limit)?;
    let mut bytes = Vec::with_capacity(usize::try_from(size).map_err(|e| e.to_string())?);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{relative}: {error}"))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(format!("{relative} grew beyond the {limit}-byte limit"));
    }
    Ok(bytes)
}

pub(crate) fn read_component(root: &Path, name: &str) -> Result<Vec<u8>, String> {
    synra_plugin_ui::artifact::check_package_artifact_path(name)
        .map_err(|error| error.to_string())?;
    read_file(root, name, MAX_WASM_BYTES)
}

pub(crate) fn read_manifest(directory: &Path) -> Result<String, String> {
    read_file(directory, "manifest.json", MAX_MANIFEST_BYTES)
        .and_then(|bytes| String::from_utf8(bytes).map_err(|error| error.to_string()))
}
