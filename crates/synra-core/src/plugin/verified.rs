//! Activate a reviewed native component using its installation record as the authority.
use std::io::Read as _;
use std::path::Path;

use synra_plugin_api::{Manifest, publisher::Fingerprint, revocation::RevocationList};
use synra_protocol::PluginId;
use synra_store::SynraDb;

use super::loader;
use crate::dispatch::PluginSet;
use crate::install::{MAX_ARTIFACT_BYTES, is_artifact_path};
use crate::transfer::ObjectDigest;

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
    let key = id.as_str();
    let snapshot = db
        .plugin_ui_snapshot(key)
        .map_err(|e| e.to_string())?
        .ok_or("plugin removed")?;
    if !snapshot.authority.enabled || !snapshot.authority.trusted {
        return Err("execution is not authorized".into());
    }
    let version = db
        .active_plugin(key)
        .map_err(|e| e.to_string())?
        .ok_or("missing installed version")?;
    if let Some(why) = revoked.revokes(key, &version.version) {
        return Err(format!("version revoked: {why}"));
    }
    if let Some(fingerprint) = &version.fingerprint {
        let parsed = Fingerprint::parse(fingerprint).map_err(|e| e.to_string())?;
        if revoked.revokes_key(&parsed).is_some()
            || db
                .publishers()
                .map_err(|e| e.to_string())?
                .iter()
                .any(|row| {
                    row.fingerprint == *fingerprint && row.trust == synra_store::TRUST_REVOKED
                })
        {
            return Err("signing key revoked".into());
        }
    }
    let text = db
        .active_plugin_manifest(key, &version.version)
        .map_err(|e| e.to_string())?
        .ok_or("missing installed manifest")?;
    let manifest = Manifest::from_json(&text).map_err(|e| e.to_string())?;
    let component = manifest
        .runtime
        .headless
        .as_ref()
        .ok_or("missing Wasm component")?;
    if manifest.id != *id
        || version.version != manifest.version
        || manifest.runtime.ui.is_some()
        || version.artifact != component.artifact
        || !is_artifact_path(&component.artifact)
    {
        return Err("inconsistent native installation".into());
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
    let limit = u64::try_from(text.len()).map_err(|e| e.to_string())?;
    if read(&dir.join("manifest.json"), limit)? != text.as_bytes() {
        return Err("the installed manifest changed".into());
    }
    let bytes = read(&dir.join(&component.artifact), MAX_ARTIFACT_BYTES)?;
    if ObjectDigest::of(&bytes).as_sri().to_string() != version.digest {
        return Err("the installed component digest changed".into());
    }
    loader::start(
        set,
        &manifest,
        bytes,
        &snapshot.grants,
        synra_plugin_api::manifest_digest(&text),
        activation,
    )?;
    Ok(())
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    if !file.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("expected a regular plugin file".into());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("the installed file exceeds its size limit".into());
    }
    Ok(bytes)
}
