//! Reinstall from one backup entry without deleting the old installation first.
use std::path::Path;

use synra_plugin_host::{Backend, verify::HostFacts};
use synra_store::{PluginEntry, SynraDb};

use super::{InstallRefusal, Installed, Origin, error, review_directory, writing};
use crate::install::PackageSource;

/// Bind the backup identity and grants to the exact verified package bytes.
/// Hold the runtime lifecycle lock until old instances have been retired.
///
/// # Errors
/// Refuses changed packages, stale grants or failed publication.
pub fn reinstall(
    db: &mut SynraDb,
    backend: &Backend,
    plugins: &Path,
    entry: &PluginEntry,
    now_ms: i64,
    facts: HostFacts,
) -> Result<Installed, InstallRefusal> {
    let source = Path::new(
        entry
            .source
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| error("missing backup source"))?,
    );
    let reviewed = if source.is_file() {
        let scratch = tempfile::tempdir().map_err(|e| error(e.to_string()))?;
        PackageSource::Manual(source).review(db, backend, scratch.path(), now_ms, facts)?
    } else {
        review_directory(db, backend, source, Origin::Manual(source), now_ms, facts)?
    };
    let manifest = reviewed.manifest();
    if manifest.id.as_str() != entry.plugin_id
        || entry
            .version
            .as_ref()
            .is_some_and(|v| v != &manifest.version)
    {
        return Err(error(
            "the package does not match the backup identifier and version",
        ));
    }
    reviewed.revalidate(db)?;
    let decision =
        crate::consent::decide(manifest, &reviewed.prepared.manifest_json, &entry.grants)
            .map_err(|e| error(e.to_string()))?;
    // A database-only restore has rows but no installed directory. A first
    // install must still refuse unrelated files occupying that path.
    let replace = reviewed.previous.is_some()
        && plugins
            .join(synra_store::sanitise_component(&entry.plugin_id))
            .try_exists()
            .map_err(|e| error(e.to_string()))?;
    let mode = writing::WriteMode::Restore {
        decision: &decision,
        enabled: entry.enabled && !entry.grants.is_empty(),
        replace,
    };
    writing::write(db, plugins, now_ms, reviewed.prepared, mode)
}
