//! A native package review owns exactly the bytes that will be installed.
mod restore;
pub use restore::reinstall;

use std::path::Path;

use synra_plugin_api::Manifest;
use synra_plugin_host::{Backend, verify::HostFacts};
use synra_registry::RegistrySource;
use synra_store::SynraDb;

use super::intent::{Intent, Origin};
use super::{InstallRefusal, Installed, Prepared, prepare, signed_publisher, writing};

/// The host may display metadata but cannot replace the reviewed bytes.
#[derive(Debug)]
pub struct ReviewedPackage {
    prepared: Prepared,
    previous: Option<String>,
    revision: Option<i64>,
    fingerprint: Option<String>,
    manual: bool,
}

fn error(reason: impl Into<String>) -> InstallRefusal {
    InstallRefusal::new("review", reason)
}

impl super::UnpackedTarball {
    /// Prepare a signed registry package for explicit review and reclaim the extracted copy.
    /// Neither a successful review nor a refusal changes the installed plugin.
    ///
    /// # Errors
    /// Rejects unsigned packages and all failures of [`super::review_package`].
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

pub(super) fn review_directory(
    db: &SynraDb,
    backend: &Backend,
    scratch: &Path,
    origin: Origin<'_>,
    now_ms: i64,
    facts: HostFacts,
) -> Result<ReviewedPackage, InstallRefusal> {
    let prepared = prepare(db, backend, scratch, now_ms, facts, Intent::Review(origin))?;
    let manifest = &prepared.manifest;
    let id = manifest.id.as_str();
    let current = db.active_plugin(id).map_err(|e| error(e.to_string()))?;
    let revision = revision(db, id)?;
    if current.is_some() != revision.is_some() {
        return Err(error("inconsistent installation metadata"));
    }
    let manual = matches!(origin, Origin::Manual(_));
    if let Some(old) = &current
        && !manual
    {
        let order = synra_plugin_api::manifest::compare_versions(&manifest.version, &old.version)
            .map_err(|e| error(e.to_string()))?;
        if !order.is_gt() {
            return Err(error("an update must advance the installed version"));
        }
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
    Ok(ReviewedPackage {
        prepared,
        manual,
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

    /// Recheck authority after background preparation and again before writing.
    ///
    /// # Errors
    /// Refuses stale decisions, revoked keys and active instances outside manual review.
    pub fn revalidate(&self, db: &SynraDb) -> Result<(), InstallRefusal> {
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
        if !self.manual && authority.is_some_and(|a| a.enabled) {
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
        Ok(())
    }

    /// Apply automatic update gates to these verified bytes, retaining their original
    /// registry provenance. The caller must serialize lifecycle changes at commit.
    ///
    /// # Errors
    /// Refuses a first install, a changed authority, or an update requiring consent.
    pub fn into_automatic(
        self,
        db: &SynraDb,
        plugins: &Path,
        policy: synra_plugin_api::update::UpdatePolicy,
    ) -> Result<super::PreparedUpdate, InstallRefusal> {
        if self.manual
            || self.previous.is_none()
            || revision(db, self.manifest().id.as_str())? != self.revision
        {
            return Err(error(
                "automatic replacement requires an unchanged installation",
            ));
        }
        super::automatic::from_prepared(db, plugins, self.prepared, policy)
    }

    /// Commit the reviewed files. The caller serializes changes to the same profile.
    ///
    /// # Errors
    /// Refuses stale decisions, revoked keys or failed writes. For manual overwrites
    /// the host must exclude dispatch until the old runtime has been retired.
    /// Other installation modes require a disabled plugin.
    pub fn install(
        self,
        db: &mut SynraDb,
        plugins: &Path,
        now_ms: i64,
    ) -> Result<Installed, InstallRefusal> {
        self.revalidate(db)?;
        let mode = if self.previous.is_some() {
            writing::WriteMode::ReviewReplacement
        } else {
            writing::WriteMode::Install
        };
        writing::write(db, plugins, now_ms, self.prepared, mode)
    }
}
