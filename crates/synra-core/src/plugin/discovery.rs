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
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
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
            let has_children = std::fs::read_dir(&path).is_ok_and(|mut inner| {
                inner.any(|child| child.is_ok_and(|child| child.path().is_dir()))
            });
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
        let Ok(manifest) = synra_plugin_api::Manifest::from_json(&text) else {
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
        let result = match db.plugin_is_installed(&plugin_id) {
            Ok(true) => continue,
            Ok(false) if crate::install::install_pending(plugins_dir, &plugin_id) => {
                Err("incomplete plugin installation".to_owned())
            }
            Ok(false) => register(db, &path, &manifest, &text, now_ms),
            Err(error) => Err(error.to_string()),
        };
        found.push(Discovered {
            plugin_id,
            problem: result.err(),
        });
    }

    found
}

/// A copied directory has no installer to record its immutable inputs. Bind
/// the component digest to the same bytes the signature covers. Do not
/// copy the user's approval or enablement from any file in this directory.
fn register(
    db: &synra_store::SynraDb,
    directory: &Path,
    manifest: &synra_plugin_api::Manifest,
    text: &str,
    now_ms: i64,
) -> Result<(), String> {
    let artifact = &manifest
        .runtime
        .headless
        .as_ref()
        .ok_or("missing headless component")?
        .artifact;
    let bytes = super::verified::read_component(directory, artifact)?;
    let digest = crate::ObjectDigest::of(&bytes).as_sri().to_string();
    let signer = signer(db, directory, manifest, text, artifact, &digest)?;
    db.register_plugin(&synra_store::PluginVersionRecord {
        plugin_id: manifest.id.as_str(),
        version: &manifest.version,
        artifact,
        digest: &digest,
        manifest: text,
        signer: signer
            .as_ref()
            .map(crate::install::SignedPublisher::as_signer),
        installed_ms: now_ms,
    })
    .map_err(|error| error.to_string())
}

/// A local development build may be unsigned. A signature that is present
/// must identify this publisher and cover exactly this manifest and artifact.
fn signer(
    db: &synra_store::SynraDb,
    directory: &Path,
    manifest: &synra_plugin_api::Manifest,
    text: &str,
    artifact: &str,
    digest: &str,
) -> Result<Option<crate::install::SignedPublisher>, String> {
    use synra_plugin_api::publisher::{Digests, PluginTrust, SignatureFile, VerifyOutcome};
    let signature = match crate::install::read_document(directory.join("signature.json")) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("signature.json could not be read: {error}")),
    };
    let document = SignatureFile::parse(&signature)
        .map_err(|error| format!("signature.json is not a signature document: {error}"))?;
    let VerifyOutcome::Good { fingerprint } = document.verify().map_err(|e| e.to_string())? else {
        return Err("the signature does not verify".into());
    };
    if document.publisher.id != manifest.publisher.id {
        return Err("the signature names another publisher".into());
    }
    let mut digests = Digests::new();
    digests.insert(artifact, digest);
    let manifest_digest = synra_plugin_api::manifest_digest(text);
    if let Some(detail) = document.subject.mismatch(&manifest_digest, &digests) {
        return Err(format!("the signature covers different bytes: {detail}"));
    }
    if let PluginTrust::Untrusted { why } =
        crate::install::trust_store(db)?.classify(&document.publisher.id, &fingerprint)
    {
        return Err(format!("the publisher is not trusted: {why}"));
    }
    Ok(Some(crate::install::SignedPublisher {
        publisher_id: document.publisher.id,
        fingerprint: fingerprint.as_str().to_owned(),
        pubkey: document.pubkey,
    }))
}
