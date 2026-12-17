//! Build a minimal bundle from the same reviewed bytes that can be activated.
use super::verified::{Verified, authorized, read};
use std::{fs::File, io::Write as _, path::Path};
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
    let package = authorized(db, plugins_dir, id, revoked)?;
    if package.version.version != version {
        return Err("the installed version changed".into());
    }
    let signature = checked_signature(&package)?;
    let file = File::create_new(archive).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1));
    let mut write = |name: &str, bytes: &[u8]| {
        zip.start_file(name, options).map_err(|e| e.to_string())?;
        zip.write_all(bytes).map_err(|e| e.to_string())
    };
    write("manifest.json", package.text.as_bytes())?;
    write(&package.version.artifact, &package.bytes)?;
    if let Some(signature) = signature {
        write("signature.json", &signature)?;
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
    let bytes = read(&package.dir.join("signature.json"), 256 * 1024)?;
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
