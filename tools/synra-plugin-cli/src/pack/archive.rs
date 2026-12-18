//! Write a native installation package or a registry tarball.

use crate::verify::{MAX_MANIFEST_BYTES, MAX_WASM_BYTES, open_file};
use std::{fs::File, io::Read as _, path::Path};

/// Writes the archive an [`Outcome::Archive`](crate::run::Outcome::Archive) describes.
///
/// # Errors
///
/// A sentence naming the file that could not be written or read.
pub fn write_archive(
    target: &Path,
    manifest: &Path,
    artifacts: &[String],
    signature: Option<&Path>,
) -> Result<(), String> {
    let [artifact] = artifacts else {
        return Err("packages require one Wasm component".into());
    };
    let directory = manifest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    synra_core::install::check_archive_target(directory, target, artifact)
        .map_err(|e| e.to_string())?;
    if manifest.file_name().is_none_or(|n| n != "manifest.json")
        || signature.is_some_and(|path| path != manifest.with_file_name("signature.json"))
    {
        return Err("unexpected package metadata path".into());
    }
    let mut output = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let file = output.as_file_mut();
    if local(target) {
        synra_core::plugin::package_native(directory, file, artifact, signature.is_some())?;
    } else {
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        append(&mut builder, directory, "manifest.json", MAX_MANIFEST_BYTES)?;
        append(&mut builder, directory, artifact, MAX_WASM_BYTES)?;
        if signature.is_some() {
            append(
                &mut builder,
                directory,
                "signature.json",
                MAX_MANIFEST_BYTES,
            )?;
        }
        let encoder = builder.into_inner().map_err(|error| error.to_string())?;
        encoder.finish().map_err(|error| error.to_string())?;
    }
    output.persist(target).map_err(|e| e.to_string())?;
    Ok(())
}

pub(super) fn local(target: &Path) -> bool {
    target
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("synra"))
}

/// Appends one file under `package/`, with fixed metadata so two packs of unchanged files match byte for byte.
fn append(
    builder: &mut tar::Builder<flate2::write::GzEncoder<&mut File>>,
    root: &Path,
    name: &str,
    limit: u64,
) -> Result<(), String> {
    let (file, size) = open_file(root, name, limit)?;
    let mut bounded = file.take(size + 1);
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    builder
        .append_data(&mut header, format!("package/{name}"), &mut bounded)
        .map_err(|error| format!("{name}: {error}"))?;
    if bounded.limit() != 1 {
        return Err(format!("{name} changed length while packing"));
    }
    Ok(())
}
