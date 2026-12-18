//! Build a minimal bundle from the same reviewed bytes that can be activated.
use super::verified::{Verified, for_export, read};
use std::{
    fs::File,
    io::{Read, Write as _},
    path::Path,
};
use synra_plugin_api::{
    publisher::{Digests, SignatureFile, VerifyOutcome},
    revocation::RevocationList,
};
use synra_protocol::PluginId;
use synra_store::SynraDb;

/// Export exactly one enabled, reviewed native version into a new, private temporary file.
/// Never walk an installation directory. It may contain private source paths or local state.
/// The caller owns cleanup of partial files and rechecks authorization before transmission.
///
/// # Errors
/// Rejects disabled, revoked, changed or oversized packages and any archive I/O failure.
pub fn export_authorized(
    db: &SynraDb,
    plugins_dir: &Path,
    id: &PluginId,
    version: &str,
    revoked: &RevocationList,
    archive: &Path,
) -> Result<(), String> {
    let package = for_export(db, plugins_dir, id, revoked)?;
    if package.version.version != version {
        return Err("the installed version changed".into());
    }
    let signature = checked_signature(&package)?;
    let mut file = File::create_new(archive).map_err(|e| e.to_string())?;
    write_bundle(
        &mut file,
        package.text.as_bytes(),
        &package.version.artifact,
        package.bytes.as_slice(),
        package.bytes.len() as u64,
        signature.as_deref(),
    )
}

/// Write a local `.synra` from a verified build directory into a new empty file.
/// The CLI verifies the build first. The recipient reviews the archive independently.
///
/// # Errors
/// Fails on unsafe paths, web assets, missing or oversized inputs, or archive errors.
pub fn package_native(
    directory: &Path,
    file: &mut File,
    artifact: &str,
    signed: bool,
) -> Result<(), String> {
    let text = read(
        &directory.join("manifest.json"),
        crate::install::MAX_DOCUMENT_BYTES,
    )?;
    let manifest = synra_plugin_api::Manifest::from_json(
        std::str::from_utf8(&text).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let component = manifest.runtime.headless.ok_or("missing Wasm component")?;
    if component.artifact != artifact || !crate::install::is_artifact_path(artifact) {
        return Err("expected a native Wasm package".into());
    }
    let path = directory.join(&component.artifact);
    let mut parent = path.parent();
    while let Some(dir) = parent.filter(|dir| *dir != directory) {
        if !dir.symlink_metadata().map_err(|e| e.to_string())?.is_dir() {
            return Err("expected an ordinary artifact directory".into());
        }
        parent = dir.parent();
    }
    let input = crate::bounded_file::open(&path, crate::install::MAX_ARTIFACT_BYTES)
        .map_err(|error| error.to_string())?;
    let size = input.metadata().map_err(|error| error.to_string())?.len();
    let signature = directory.join("signature.json");
    if signature.try_exists().map_err(|e| e.to_string())? != signed {
        return Err("signature presence changed after verification".into());
    }
    let signature = signed
        .then(|| read(&signature, crate::install::MAX_DOCUMENT_BYTES))
        .transpose()?;
    write_bundle(
        file,
        &text,
        &component.artifact,
        input,
        size,
        signature.as_deref(),
    )
}

fn write_bundle(
    file: &mut File,
    manifest: &[u8],
    artifact: &str,
    component: impl Read,
    size: u64,
    signature: Option<&[u8]>,
) -> Result<(), String> {
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1));
    if size > crate::install::MAX_ARTIFACT_BYTES {
        return Err("component exceeds package limit".into());
    }
    zip.start_file("manifest.json", options)
        .map_err(|e| e.to_string())?;
    zip.write_all(manifest).map_err(|e| e.to_string())?;
    zip.start_file(artifact, options)
        .map_err(|e| e.to_string())?;
    // A changing input must not leave a partial archive or grow past the byte budget.
    let copied =
        std::io::copy(&mut component.take(size + 1), &mut zip).map_err(|e| e.to_string())?;
    if copied != size {
        return Err("component length changed while packaging".into());
    }
    if let Some(signature) = signature {
        zip.start_file("signature.json", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(signature).map_err(|e| e.to_string())?;
    }
    let file = zip.finish().map_err(|e| e.to_string())?;
    if file.metadata().map_err(|e| e.to_string())?.len() > crate::install::MAX_PACKAGE_BYTES {
        return Err("the exported package exceeds the transfer limit".into());
    }
    Ok(())
}

fn checked_signature(package: &Verified) -> Result<Option<Vec<u8>>, String> {
    let Some(expected) = &package.version.fingerprint else {
        return Ok(None);
    };
    let bytes = read(
        &package.dir.join("signature.json"),
        crate::install::MAX_DOCUMENT_BYTES,
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let document = SignatureFile::parse(text).map_err(|e| e.to_string())?;
    let mut digests = Digests::new();
    digests.insert(&package.version.artifact, &package.version.digest);
    let manifest = synra_plugin_api::manifest_digest(&package.text);
    let outcome = document.verify().map_err(|e| e.to_string())?;
    if !matches!(outcome, VerifyOutcome::Good { fingerprint } if fingerprint.as_str() == expected)
        || package.version.publisher_id.as_ref() != Some(&document.publisher.id)
        || !document.subject.matches(&manifest, &digests)
    {
        return Err("the installed package signature changed".into());
    }
    Ok(Some(bytes))
}

#[test]
fn a_component_that_changes_size_cannot_be_published() {
    for size in [2, 4] {
        let mut file = tempfile::tempfile().unwrap();
        let error =
            write_bundle(&mut file, b"{}", "guest.wasm", &b"abc"[..], size, None).unwrap_err();
        assert!(error.contains("length changed"), "{error}");
    }
}
