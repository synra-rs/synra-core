//! Decide whether a replacement retains a previous consent record.
use super::signed_publisher;
use std::path::Path;

pub(super) fn continued_consent(
    directory: &Path,
    candidate: &synra_plugin_api::Manifest,
    signature: Option<&str>,
) -> Option<String> {
    let previous_text = crate::install::read_document(directory.join("manifest.json")).ok()?;
    let previous = synra_plugin_api::Manifest::from_json(&previous_text).ok()?;
    if previous.publisher.id != candidate.publisher.id
        || candidate
            .capabilities
            .iter()
            .any(|cap| !previous.capabilities.iter().any(|old| old.cap == cap.cap))
    {
        return None;
    }
    let previous_signature = match crate::install::read_document(directory.join("signature.json")) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    match (previous_signature.as_deref(), signature) {
        (None, None) => {}
        (Some(old), Some(new)) => {
            let old = signed_publisher(old)?;
            let new = signed_publisher(new)?;
            if old.publisher_id != new.publisher_id || old.fingerprint != new.fingerprint {
                return None;
            }
        }
        _ => return None,
    }
    Some(synra_plugin_api::manifest_digest(&previous_text))
}
