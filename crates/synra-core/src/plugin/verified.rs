//! Activate a reviewed native component using its installation record as the authority.
use std::path::Path;

use synra_plugin_api::{Manifest, publisher::Fingerprint, revocation::RevocationList};
use synra_protocol::PluginId;
use synra_store::SynraDb;

use super::loader;
use crate::dispatch::PluginSet;
use crate::install::{MAX_ARTIFACT_BYTES, is_artifact_path};
use crate::transfer::ObjectDigest;

pub(super) struct Verified {
    pub manifest: Manifest,
    pub text: String,
    pub bytes: Vec<u8>,
    pub grants: Vec<synra_store::PluginGrantRow>,
    pub version: synra_store::ActiveVersion,
    pub dir: std::path::PathBuf,
}

/// Read one enabled package into memory, check the bytes, then activate those exact bytes.
/// The caller serializes runtime mutations with consent, disable and replacement.
/// No application database lock should be held while calling the guest.
///
/// # Errors
/// Refuses incomplete consent, changed bytes, revoked packages and failed activation.
pub fn load_authorized(
    set: &mut PluginSet,
    db: &SynraDb,
    plugins_dir: &Path,
    id: &PluginId,
    revoked: &RevocationList,
    activation: &str,
) -> Result<(), String> {
    let package = verify(record(db, id, revoked)?, plugins_dir, id)?;
    loader::start(set, package, activation).map(|_| ())
}

pub(super) fn for_export(
    db: &SynraDb,
    plugins_dir: &Path,
    id: &PluginId,
    revoked: &RevocationList,
) -> Result<Verified, String> {
    // Export must not change enablement behind the running instance's back.
    let state = checked_record(db, id, revoked, Purpose::Export)?;
    verify(state, plugins_dir, id)
}

#[derive(Clone, Copy)]
enum Purpose {
    Activate,
    Export,
}

pub(super) fn record(
    db: &SynraDb,
    id: &PluginId,
    revoked: &RevocationList,
) -> Result<synra_store::PluginActivation, String> {
    checked_record(db, id, revoked, Purpose::Activate)
}

fn checked_record(
    db: &SynraDb,
    id: &PluginId,
    revoked: &RevocationList,
    purpose: Purpose,
) -> Result<synra_store::PluginActivation, String> {
    let key = id.as_str();
    let record = db
        .plugin_activation(key)
        .map_err(|e| e.to_string())?
        .ok_or("missing installed version or manifest")?;
    if !record.authority.enabled || !record.authority.trusted {
        return Err("execution is not authorized".into());
    }
    if let Some(why) = revoked.revokes(key, &record.version.version) {
        if matches!(purpose, Purpose::Export) {
            return Err(format!("version revoked: {why}"));
        }
        db.set_plugin_enabled(key, false, synra_store::sqlite::now_ms())
            .map_err(|error| format!("version revoked: {why}; could not disable: {error}"))?;
        return Err(format!("version revoked and disabled: {why}"));
    }
    if let Some(fingerprint) = &record.version.fingerprint {
        let parsed = Fingerprint::parse(fingerprint).map_err(|e| e.to_string())?;
        if record.key_revoked || revoked.revokes_key(&parsed).is_some() {
            return Err("signing key revoked".into());
        }
    }
    Ok(record)
}

pub(super) fn verify(
    snapshot: synra_store::PluginActivation,
    plugins_dir: &Path,
    id: &PluginId,
) -> Result<Verified, String> {
    let key = id.as_str();
    let version = snapshot.version;
    let text = snapshot.manifest;
    let manifest = Manifest::from_json(&text).map_err(|e| e.to_string())?;
    let component = manifest
        .runtime
        .headless
        .as_ref()
        .ok_or("missing headless Wasm component")?;
    if manifest.id != *id
        || version.version != manifest.version
        || version.artifact != component.artifact
        || !is_artifact_path(&component.artifact)
    {
        return Err("inconsistent native installation".into());
    }
    if snapshot.grants.is_empty() && !manifest.capabilities.is_empty() {
        return Err("it has not been confirmed by the user".into());
    }
    let digest = synra_plugin_api::manifest_digest(&text);
    if snapshot
        .grants
        .iter()
        .any(|grant| grant.manifest_digest != digest)
    {
        return Err(
            "it has changed since the user confirmed it, and needs confirming again".into(),
        );
    }
    if snapshot.grants.len() != manifest.capabilities.len()
        || manifest
            .capabilities
            .iter()
            .any(|cap| !snapshot.grants.iter().any(|g| g.capability == cap.cap))
    {
        return Err("capability decisions are incomplete".into());
    }
    let dir = plugins_dir.join(synra_store::sanitise_component(key));
    let bytes = committed_bytes(&dir, &text, &version)?;
    Ok(Verified {
        manifest,
        text,
        bytes,
        grants: snapshot.grants,
        version,
        dir,
    })
}

/// Verify disk contents against a committed record without granting execution.
pub(crate) fn committed_bytes(
    dir: &Path,
    text: &str,
    version: &synra_store::ActiveVersion,
) -> Result<Vec<u8>, String> {
    if dir.is_symlink() {
        return Err("linked installation path".into());
    }
    let current = crate::install::read_document(dir.join("manifest.json"))
        .map_err(|error| format!("cannot read the installed manifest: {error}"))?;
    if current != text {
        return Err(
            "the manifest changed since the user confirmed it; reinstall for review".into(),
        );
    }
    let bytes = read_component(dir, &version.artifact)?;
    if ObjectDigest::of(&bytes).as_sri().to_string() != version.digest {
        return Err("the installed component digest changed".into());
    }
    Ok(bytes)
}

pub(super) fn read_component(directory: &Path, artifact: &str) -> Result<Vec<u8>, String> {
    if !is_artifact_path(artifact) || directory.is_symlink() {
        return Err("invalid installation path".into());
    }
    let mut path = directory.to_owned();
    for part in Path::new(artifact) {
        path.push(part);
        if path.is_symlink() {
            return Err("linked installation path".into());
        }
    }
    read(&path, MAX_ARTIFACT_BYTES)
        .map_err(|error| format!("the artifact could not be read: {error}"))
}

pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    crate::bounded_file::read(path, limit).map_err(|error| error.to_string())
}
