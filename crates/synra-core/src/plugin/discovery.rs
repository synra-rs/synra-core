//! Recording plugin directories the database has not seen.
//!
//! # Why this lives in the kernel rather than in one host
//!
//! Because both hosts own a `plugins/` directory and both need the same three decisions about it: which directories are
//! plugins, which identifiers they have, and why one that is not a plugin is being reported. The daemon had this scan
//! first; the desktop shell did not, so a directory copied into the window's data directory was invisible there while
//! the same directory beside the daemon showed up — two answers to "what is installed" on one machine.
//!
//! # ★ Why it exists at all: the subsystem had no way in
//!
//! A plugin could not reach the database in production at all. The only writer of a `plugins` row was
//! `SynraDb::insert_plugin`, and every caller of it was a test — so `load_installed` read `db.plugins()` and always got
//! an empty list. Nothing was broken in a way anyone could see; the host simply had no plugins, forever, whatever was on
//! disk. The same hole is why `plugin_grants` had no writer and why `set_plugin_trusted` was test-only: they are steps of
//! a lifecycle whose first step was missing.
//!
//! This is the first step, in the narrowest form that is honest about consent: **a directory that exists is recorded, and
//! is neither enabled nor trusted.** Dropping a directory on disk is not a decision by anybody, so it must not be one —
//! `should_run` is `enabled && trusted`, and this writes neither. What it does is make the plugin *visible*: it appears in
//! `plugins_list`, a user can see what it asks for, and the enable/consent steps have a row to act on.
//!
//! # Why it does not trust, and why that is the whole point
//!
//! Because the alternative — trusting whatever is found in the directory — would make the directory a privilege boundary,
//! and a plugin directory is writable by anything running as the user. The design's consent step exists so that installing
//! and approving are two acts, and collapsing them here would remove the only gate that is currently within reach.
//!
//! # Why the manifest is parsed rather than assumed
//!
//! A directory that is not a plugin — a stray file, a half-copied install, a build's output — must not become a row. The
//! parse is the whole test, and a directory that fails it is reported so the reason is not silent.
//!
//! # ★ Why one level, and why the manifest decides the identifier
//!
//! The installer writes one directory per plugin, named [`synra_store::sanitise_component`]: `@acme/hello` lives in
//! `plugins/acme+hello`. This scan used to read two levels and take the identifier from the directory path, because the
//! loader did the same — and both were wrong about what the installer wrote, so a plugin installed by either host was
//! recorded and then could not be loaded. The identifier now comes from the manifest, and a directory whose name does not
//! match the sanitised id is reported with the name it should have rather than becoming a row that can never load.

use std::path::Path;

/// One plugin directory a host looked at, and what came of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    /// The directory's name, which is the plugin's identifier.
    pub plugin_id: String,
    /// Why it was not recorded, when it was not.
    ///
    /// `None` means a row now exists. A reason is reported rather than dropped because a directory that looks like a
    /// plugin and is not one is the difference between "the user has nothing installed" and "the user's installation is
    /// half-copied", and only one of those needs acting on.
    pub problem: Option<String>,
}

/// Records every plugin directory the database does not know about, as installed and switched off.
pub fn record_discovered_plugins(
    db: &synra_store::SynraDb,
    plugins_dir: &Path,
    now_ms: i64,
) -> Vec<Discovered> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(plugins_dir) else {
        // A plugins directory that does not exist yet is an installation with nothing installed, which is the ordinary
        // state of a fresh one. Reporting it would make every first run print a warning.
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(directory_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };

        if !path.join("manifest.json").is_file() {
            // ★ A directory with no manifest is reported only when it has nowhere to hide a plugin.
            //
            // The installer writes one directory per plugin, named [`synra_store::sanitise_component`] — `@acme/hello`
            // lives in `plugins/acme+hello`. A directory that has children and no manifest is therefore not a
            // half-copied plugin but the shape an older layout used (a scope directory), and reporting it would put a
            // warning in front of every user whose plugin directory predates the sanitised name. One that has no
            // children is a stray or a half-copy, and the user needs to know which.
            let has_children = std::fs::read_dir(&path)
                .is_ok_and(|mut inner| inner.any(|child| child.is_ok_and(|child| child.path().is_dir())));
            if !has_children {
                found.push(Discovered {
                    plugin_id: directory_name.to_owned(),
                    problem: Some("no manifest.json".to_owned()),
                });
            }
            continue;
        }

        // ★ The identifier is the **manifest's**, not the directory's, and the directory has to agree with it.
        //
        // The installer names the directory after the sanitised id. A directory copied in by hand under another name
        // would be recorded under an id whose loader looks somewhere else — a row that can never load. Checking the two
        // against each other catches the mistake here, with a sentence that says what to rename it to.
        let Ok(text) = crate::install::read_document(path.join("manifest.json")) else {
            found.push(Discovered {
                plugin_id: directory_name.to_owned(),
                problem: Some("no manifest.json".to_owned()),
            });
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<synra_plugin_api::Manifest>(&text) else {
            found.push(Discovered {
                plugin_id: directory_name.to_owned(),
                problem: Some("the manifest is not readable".to_owned()),
            });
            continue;
        };
        let plugin_id = manifest.id.as_str().to_owned();
        let expected = synra_store::sanitise_component(&plugin_id);
        if directory_name != expected {
            found.push(Discovered {
                plugin_id,
                problem: Some(format!(
                    "the directory is named `{directory_name}` but this id lives in `{expected}`"
                )),
            });
            continue;
        }

        // Already known: the database is the record, and re-reading the manifest on every start would make the host the
        // thing that decides what a plugin declares rather than what the user approved.
        if db.plugin_is_installed(&plugin_id).unwrap_or(false) {
            continue;
        }

        // ★ A signature in the directory is checked here, because this scan is the **second** way into `plugins/`.
        //
        // `plugin install` runs the eleven checks; a directory copied in by hand — which is what an author does while
        // developing, and what this scan exists for — used to be recorded as installed on the strength of a manifest. So
        // a package whose `plugin.wasm` had been replaced beside a genuine `signature.json` became an installed plugin,
        // and the consent prompt would then be about a document nobody had signed.
        if let Some(problem) = signature_problem(&path, &manifest, &text) {
            found.push(Discovered {
                plugin_id,
                problem: Some(problem),
            });
            continue;
        }

        match db.insert_plugin(&plugin_id, false, false, "installed", now_ms, now_ms) {
            Ok(()) => found.push(Discovered { plugin_id, problem: None }),
            Err(error) => found.push(Discovered { plugin_id, problem: Some(error.to_string()) }),
        }
    }

    found
}

/// Whether a package's own signature agrees with the bytes in its directory.
///
/// # Why the scan checks this and does not run the eleven checks
///
/// Because the scan runs at every start and the full pipeline compiles an artifact; a signature check costs one hash per
/// file and no engine. What it catches is the case that matters for a hand-copied directory: **the signature does not
/// describe what is here** — a replaced artifact, an edited manifest, a `signature.json` copied from another release.
///
/// # Why an unsigned package is not refused
///
/// Because that is what an author's own build produces, and the design allows a local unsigned install in development.
/// The row it gets is untrusted and disabled, so the consent prompt is still the gate; what changes is that a *signed*
/// package can no longer claim to be one while carrying other bytes.
fn signature_problem(
    directory: &Path,
    manifest: &synra_plugin_api::Manifest,
    manifest_json: &str,
) -> Option<String> {
    let text = match crate::install::read_document(directory.join("signature.json")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => return Some(format!("signature.json could not be read: {error}")),
    };
    let document = match synra_plugin_api::publisher::SignatureFile::parse(&text) {
        Ok(document) => document,
        Err(error) => return Some(format!("signature.json is not a signature document: {error}")),
    };
    let outcome = match document.verify() {
        Ok(outcome) => outcome,
        Err(error) => return Some(format!("the signature does not verify: {error}")),
    };
    let synra_plugin_api::publisher::VerifyOutcome::Good { fingerprint } = outcome else {
        return Some("the signature does not verify".to_owned());
    };

    let mut digests = synra_plugin_api::publisher::Digests::new();
    for name in crate::install::artifact_names(manifest) {
        let bytes = match crate::bounded_file::read(
            &directory.join(&name),
            crate::install::MAX_ARTIFACT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(error) => return Some(format!("{name}, which the manifest names, could not be read: {error}")),
        };
        digests.insert(name, crate::ObjectDigest::of(&bytes).as_sri().to_string());
    }
    // ★ The manifest's digest is the contract's own function, not an SRI hash: `manifest_digest` hashes the bytes on
    // disk in hex, which is what the CLI signs against. Artifacts are SRI — the two encodings differ on purpose, and
    // using the wrong one for either side makes a genuine signature look like it covers a different document.
    let manifest_digest = synra_plugin_api::manifest_digest(manifest_json);
    if let Some(detail) = document.subject.mismatch(&manifest_digest, &digests) {
        // The same wording the pipeline's own refusal uses, so two reports of one condition read alike.
        return Some(format!("the signature covers different bytes: {detail}"));
    }

    // A revoked key, or a key that changed for a publisher this device has seen, is a refusal a user cannot consent past.
    // An unknown publisher is not: that is the first install from somebody, and consent is where the user decides.
    if let synra_plugin_api::publisher::PluginTrust::Untrusted { why } =
        synra_plugin_api::publisher::PublisherTrustStore::new().classify(&document.publisher.id, &fingerprint)
    {
        return Some(format!("the publisher is not trusted: {why}"));
    }
    None
}
