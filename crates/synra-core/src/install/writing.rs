//! Commit verified bytes, keeping the previous directory until the version row lands.

mod consent;
#[cfg(test)]
pub(super) mod faults;
use consent::continued_consent;
#[cfg(test)]
use faults::{Boundary, write_file};
#[cfg(not(test))]
use std::fs::write as write_file;
use std::path::Path;

use super::{InstallRefusal, Installed, Prepared, discard, signed_publisher};

#[derive(Clone, Copy)]
pub(super) enum WriteMode<'a> {
    Install,
    Replace,
    /// A local package review never grants the replacement permission to run.
    ReviewReplacement,
    Restore {
        decision: &'a crate::consent::Decision,
        enabled: bool,
        replace: bool,
    },
    Automatic(&'a synra_store::PluginUpdateCheck),
}

pub(super) fn write(
    db: &mut synra_store::SynraDb,
    plugins_dir: &Path,
    now_ms: i64,
    prepared: Prepared,
    mode: WriteMode<'_>,
) -> Result<Installed, InstallRefusal> {
    let replace = !matches!(
        mode,
        WriteMode::Install | WriteMode::Restore { replace: false, .. }
    );
    let Prepared {
        manifest,
        manifest_json,
        files,
        signature,
        headless,
        artifact_digest,
        warnings,
    } = prepared;
    let plugin_id = manifest.id.to_string();
    let version = manifest.version.clone();
    // ── Writing, atomically ─────────────────────────────────────────────────────────────────────────────────────────
    //
    // A staging directory beside the destination and one rename: a plugin directory that exists is one `load_one`
    // will look at, so half an install must never be visible under the name it will be loaded from.
    // ★ The directory name is the **sanitised** identifier, not the raw one. A scoped id (`@acme/hello`) contains a
    // separator, so joining it raw produced `plugins/@acme/hello` — nested two levels deep — while `Paths::plugin_dir`,
    // the removal, the sweep and the data sandbox all name `plugins/acme+hello`. The installer was the one place that
    // disagreed, which made an uninstall delete a directory that never existed while the artifact stayed beside it.
    let destination = plugins_dir.join(synra_store::sanitise_component(&plugin_id));
    // An update replaces exactly this directory; an install has nothing to replace and refuses rather than overwriting a
    // copy the user did not ask to lose.
    if destination.exists() && !replace {
        return Err(InstallRefusal::new(
            "write",
            format!("{} already exists on disk", destination.display()),
        ));
    }
    let parent = destination.parent().ok_or_else(|| {
        InstallRefusal::new(
            "write",
            format!("{} has no parent directory", destination.display()),
        )
    })?;
    std::fs::create_dir_all(parent)
        .map_err(|error| InstallRefusal::new("write", format!("{}: {error}", parent.display())))?;
    // ★ The staging area is **outside** `plugins/`, and that is not tidiness.
    //
    // `record_discovered_plugins` treats any directory that contains a manifest as an installed plugin, so a half-written
    // staging directory inside the plugins tree would be discovered on the next start as a plugin with a truncated
    // artifact — an install that failed would become a plugin that is broken. Under `<data>/.install-staging/` it is only
    // what it is, and it is on the same volume as the destination, so the rename below stays a rename.
    let staging_root = super::recovery::staging_root(plugins_dir);
    if super::recovery::removal::pending(&staging_root, &manifest.id) {
        return Err(InstallRefusal::new(
            "write",
            "an earlier removal needs recovery",
        ));
    }
    std::fs::create_dir_all(&staging_root).map_err(|error| {
        InstallRefusal::new("write", format!("{}: {error}", staging_root.display()))
    })?;
    // ★ The identifier is flattened, not used as a path: an id contains a slash (`@acme/hello`), and a staging name
    // built from it would name a directory two levels down — which is the error this line was first written with.
    let staging = staging_root.join(format!("{}.{now_ms}", plugin_id.replace(['/', '\\'], "_")));
    if staging.exists() {
        // A leftover from a crash. Refused rather than removed: the recursive delete the removal would need is the
        // sandbox's operation, not this module's, and a timestamp collision is a clock that went backwards.
        return Err(InstallRefusal::new(
            "write",
            format!("{} is left over from an earlier install", staging.display()),
        ));
    }
    std::fs::create_dir(&staging)
        .map_err(|error| InstallRefusal::new("write", format!("{}: {error}", staging.display())))?;
    let mut failure: Option<String> = None;
    for (name, bytes) in &files {
        let target = staging.join(name);
        if let Some(parent) = target.parent()
            && let Err(error) = std::fs::create_dir_all(parent)
        {
            failure = Some(format!("{name}: {error}"));
            break;
        }
        if let Err(error) = write_file(target, bytes) {
            failure = Some(format!("{name}: {error}"));
            break;
        }
    }
    if let Some(reason) = failure {
        discard(&staging, &files);
        return Err(InstallRefusal::new("write", reason));
    }

    let backup = if replace {
        let path = super::recovery::backup_path(&staging_root, &plugin_id);
        // A process can die between the two renames or before the DB commit.
        // Only recovery can determine which copy the installation record owns.
        if !matches!(path.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            discard(&staging, &files);
            return Err(InstallRefusal::new(
                "write",
                "an earlier replacement needs recovery",
            ));
        }
        if let Err(error) = std::fs::rename(&destination, &path) {
            discard(&staging, &files);
            return Err(InstallRefusal::new(
                "write",
                format!("{}: {error}", destination.display()),
            ));
        }
        #[cfg(test)]
        faults::checkpoint(Boundary::Backup);
        Some(path)
    } else {
        None
    };

    let marker = (!replace)
        .then(|| super::recovery::initial::begin(&staging_root, &plugin_id, &manifest_json))
        .transpose()
        .map_err(|error| {
            discard(&staging, &files);
            InstallRefusal::new("write", format!("cannot journal installation: {error}"))
        })?;
    if let Err(error) = std::fs::rename(&staging, &destination) {
        if let Some(marker) = marker {
            let _ = std::fs::remove_file(marker);
        }
        discard(&staging, &files);
        if let Some(backup) = &backup {
            // An unexpected destination was never ours to delete.
            let _ = std::fs::rename(backup, &destination);
        }
        return Err(InstallRefusal::new(
            "write",
            format!("{}: {error}", destination.display()),
        ));
    }

    #[cfg(test)]
    faults::checkpoint(Boundary::Published);

    // ── The row, and the rollback if it does not land ───────────────────────────────────────────────────────────────
    //
    // The two writes — the directory and the row — cannot both be atomic together, so the directory is undone when the
    // row fails. The other order would leave a row naming files that were never written, which `load_installed` would
    // report as a broken plugin rather than as a failed install.
    //
    // An update does not insert: the row (and the user's enabled decision) already exists, and installing a new version is
    // not the moment to forget that the plugin was on — **unless it asks for more**. A new capability is a decision the
    // user made about the old package and not about this one, so the plugin comes back switched off and untrusted, and
    // the consent screen asks again. The version, enabled flag and inherited decisions commit in one transaction.
    let previous_digest = backup
        .as_deref()
        .filter(|_| {
            !matches!(
                mode,
                WriteMode::ReviewReplacement | WriteMode::Restore { .. }
            )
        })
        .and_then(|directory| continued_consent(directory, &manifest, signature.as_deref()));
    let manifest_digest = synra_plugin_api::manifest_digest(&manifest_json);
    let capabilities: Vec<String> = manifest
        .capabilities
        .iter()
        .map(|cap| cap.cap.clone())
        .collect();
    let active_digest = if headless.is_some() {
        artifact_digest
    } else {
        String::new()
    };
    // Commit the first sighting and the version together. Losing either one
    // makes the publisher history inconsistent after an interrupted install.
    let signed_by = signature.as_deref().and_then(signed_publisher);
    let record = synra_store::PluginVersionRecord {
        plugin_id: &plugin_id,
        version: &version,
        artifact: headless.as_deref().unwrap_or_default(),
        digest: &active_digest,
        manifest: &manifest_json,
        signer: signed_by.as_ref().map(super::SignedPublisher::as_signer),
        installed_ms: now_ms,
    };
    let recorded = if let WriteMode::Restore {
        decision, enabled, ..
    } = mode
    {
        db.restore_plugin(&record, &decision.pairs(), decision.digest(), enabled)
    } else if replace {
        db.replace_plugin_version(&synra_store::PluginReplacement {
            record,
            manifest_digest: &manifest_digest,
            previous_manifest_digest: previous_digest.as_deref(),
            capabilities: &capabilities,
            expected_update: match mode {
                WriteMode::Automatic(check) => Some(check),
                _ => None,
            },
        })
    } else {
        db.register_plugin(&record)
    };
    if let Err(error) = recorded {
        if let Some(backup) = &backup {
            let _ = synra_store::remove_tree(plugins_dir, &destination);
            let _ = std::fs::rename(backup, &destination);
        } else {
            // The failed transaction already rolled back. A concurrent install may own this ID.
            discard(&destination, &files);
            if let Some(marker) = marker
                && matches!(destination.try_exists(), Ok(false))
            {
                let _ = std::fs::remove_file(marker);
            }
        }
        return Err(InstallRefusal::new("record", error.to_string()));
    }

    #[cfg(test)]
    faults::checkpoint(Boundary::Committed);

    if let Some(marker) = marker {
        let _ = std::fs::remove_file(marker);
    }

    // ★ The old directory is removed only now: it was the rollback for both the move and the version row, and deleting it
    // earlier would have made a failed record unrecoverable.
    if let Some(backup) = backup {
        let _ = synra_store::remove_tree(&staging_root, &backup);
    }

    Ok(Installed {
        plugin_id,
        version,
        path: destination,
        warnings,
        signed_by,
    })
}
