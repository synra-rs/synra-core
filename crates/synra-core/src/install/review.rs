//! A native package review owns exactly the bytes that will be installed.
use std::path::Path;

use synra_plugin_api::Manifest;
use synra_plugin_host::{Backend, verify::HostFacts};
use synra_registry::RegistrySource;
use synra_store::SynraDb;

use super::{InstallRefusal, Installed, Prepared, prepare, signed_publisher, writing};

/// The host may display metadata but cannot replace the reviewed bytes.
#[derive(Debug)]
pub struct ReviewedPackage {
    prepared: Prepared,
    previous: Option<String>,
    revision: Option<i64>,
    fingerprint: Option<String>,
}

fn error(reason: impl Into<String>) -> InstallRefusal {
    InstallRefusal::new("review", reason)
}

/// Verify an archive in an empty private scratch directory owned and reclaimed by the caller.
/// Does not modify installed state, execute the guest or grant any authority.
///
/// # Errors
/// Rejects invalid packages, Web UI artifacts, publisher changes and version regressions.
pub fn review_package(
    db: &SynraDb,
    backend: &Backend,
    archive: &Path,
    scratch: &Path,
    now_ms: i64,
    facts: HostFacts,
) -> Result<ReviewedPackage, InstallRefusal> {
    if std::fs::read_dir(scratch)
        .map_err(|e| error(e.to_string()))?
        .next()
        .is_some()
    {
        return Err(error("review requires an empty private directory"));
    }
    synra_plugin_ui::artifact::unpack(
        archive,
        scratch,
        synra_plugin_ui::artifact::ArchiveLimits::package(),
    )
    .map_err(|e| error(e.to_string()))?;
    review_directory(db, backend, scratch, Origin::Local(archive), now_ms, facts)
}

#[derive(Clone, Copy)]
enum Origin<'a> {
    Local(&'a Path),
    Registry(&'a RegistrySource),
}

impl super::UnpackedTarball {
    /// Prepare a signed registry package for explicit review and reclaim the extracted copy.
    /// Neither a successful review nor a refusal changes the installed plugin.
    ///
    /// # Errors
    /// Rejects unsigned packages and all failures of [`review_package`].
    pub fn review(
        self,
        db: &SynraDb,
        backend: &Backend,
        source: &RegistrySource,
        now_ms: i64,
        facts: HostFacts,
    ) -> Result<ReviewedPackage, InstallRefusal> {
        let reviewed = review_directory(
            db,
            backend,
            self.path(),
            Origin::Registry(source),
            now_ms,
            facts,
        );
        self.cleanup();
        reviewed
    }
}

fn review_directory(
    db: &SynraDb,
    backend: &Backend,
    scratch: &Path,
    origin: Origin<'_>,
    now_ms: i64,
    facts: HostFacts,
) -> Result<ReviewedPackage, InstallRefusal> {
    let path = scratch.join("manifest.json");
    if path.metadata().map_err(|e| error(e.to_string()))?.len() > 256 * 1024 {
        return Err(error("manifest exceeds 256 KiB"));
    }
    let manifest =
        Manifest::from_json(&std::fs::read_to_string(path).map_err(|e| error(e.to_string()))?)
            .map_err(|e| error(e.to_string()))?;
    if manifest.runtime.ui.is_some() || manifest.runtime.headless.is_none() {
        return Err(InstallRefusal::new(
            "runtime",
            "a native package requires a Wasm component without a Web UI",
        ));
    }
    let id = manifest.id.as_str();
    let current = db.active_plugin(id).map_err(|e| error(e.to_string()))?;
    let revision = revision(db, id)?;
    if current.is_some() != revision.is_some() {
        return Err(error("inconsistent installation metadata"));
    }
    if let Some(old) = &current {
        let order = synra_plugin_api::manifest::compare_versions(&manifest.version, &old.version)
            .map_err(|e| error(e.to_string()))?;
        if !order.is_gt() {
            return Err(error("an update must advance the installed version"));
        }
    }
    let mut prepared = prepare(db, backend, scratch, now_ms, facts, current.is_some())?;
    if manifest != prepared.manifest {
        return Err(error("package metadata changed during review"));
    }
    let fingerprint = prepared
        .signature
        .as_deref()
        .and_then(signed_publisher)
        .map(|s| s.fingerprint);
    if let Some(old) = &current {
        let original = db
            .active_plugin_manifest(id, &old.version)
            .map_err(|e| error(e.to_string()))?
            .ok_or_else(|| error("missing installed manifest"))?;
        let publisher = Manifest::from_json(&original)
            .map_err(|e| error(e.to_string()))?
            .publisher;
        if publisher.id != manifest.publisher.id || old.fingerprint != fingerprint {
            return Err(error(
                "an update must keep the installed publisher and signing key",
            ));
        }
    }
    let note = prepared
        .files
        .iter_mut()
        .find(|(name, _)| name == "source.json")
        .ok_or_else(|| error("missing source record"))?;
    let source = match origin {
        Origin::Local(archive) => serde_json::json!({
            "path": archive.to_string_lossy(), "installedAtMs": now_ms
        }),
        Origin::Registry(registry) => {
            if fingerprint.is_none() {
                return Err(InstallRefusal::new(
                    "signature",
                    "registry packages must be signed",
                ));
            }
            serde_json::json!({
                "registry": registry.url(), "kind": registry.kind(), "installedAtMs": now_ms
            })
        }
    };
    note.1 = serde_json::to_vec(&source).map_err(|e| error(e.to_string()))?;
    Ok(ReviewedPackage {
        prepared,
        fingerprint,
        revision,
        previous: current.map(|v| v.version),
    })
}

fn revision(db: &SynraDb, id: &str) -> Result<Option<i64>, InstallRefusal> {
    Ok(db
        .plugin_authority(id)
        .map_err(|e| error(e.to_string()))?
        .map(|a| a.revision))
}

impl ReviewedPackage {
    /// The manifest verified against the retained component.
    #[must_use]
    pub const fn manifest(&self) -> &Manifest {
        &self.prepared.manifest
    }

    /// The verified signing fingerprint. A local package may be unsigned.
    #[must_use]
    pub fn fingerprint(&self) -> Option<&str> {
        self.fingerprint.as_deref()
    }

    /// Installed version this package would replace.
    #[must_use]
    pub fn previous_version(&self) -> Option<&str> {
        self.previous.as_deref()
    }

    /// Non-fatal verification diagnostics.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.prepared.warnings
    }

    /// Commit the reviewed files. The caller serializes changes to the same profile.
    ///
    /// # Errors
    /// Refuses stale decisions, active instances, revoked keys or failed writes.
    pub fn install(
        self,
        db: &mut SynraDb,
        plugins: &Path,
        now_ms: i64,
    ) -> Result<Installed, InstallRefusal> {
        let manifest = &self.prepared.manifest;
        let id = manifest.id.as_str();
        let authority = db.plugin_authority(id).map_err(|e| error(e.to_string()))?;
        if authority.map(|a| a.revision) != self.revision
            || db
                .active_plugin(id)
                .map_err(|e| error(e.to_string()))?
                .map(|v| v.version)
                != self.previous
        {
            return Err(error("installation changed since review"));
        }
        if authority.is_some_and(|a| a.enabled) {
            return Err(error("disable the plugin before replacing it"));
        }
        if let Some(key) = &self.fingerprint {
            for row in db.publishers().map_err(|e| error(e.to_string()))? {
                if (row.trust == synra_store::TRUST_REVOKED && row.fingerprint == *key)
                    || (row.trust == synra_store::TRUST_TRUSTED
                        && row.publisher_id == manifest.publisher.id
                        && row.fingerprint != *key)
                {
                    return Err(error("publisher trust changed since review"));
                }
            }
        }
        let mode = if self.previous.is_some() {
            writing::WriteMode::ReviewReplacement
        } else {
            writing::WriteMode::Install
        };
        writing::write(db, plugins, now_ms, self.prepared, mode)
    }
}
