//! Verify installation bytes outside the shared runtime's critical section.
use std::path::Path;

use synra_plugin_api::revocation::RevocationList;
use synra_protocol::PluginId;
use synra_store::SynraDb;

use super::{loader, verified};
use crate::dispatch::PluginSet;

/// The exact bytes and authority reviewed for one pending activation.
/// Private fields prevent callers substituting a different manifest or component.
pub struct PreparedActivation {
    package: verified::Verified,
    revision: i64,
}

impl PreparedActivation {
    /// Reads the committed manifest and artifact with no runtime lock held.
    ///
    /// # Errors
    /// Refuses unauthorized, incomplete, revoked or modified installations.
    pub fn prepare(
        db: &SynraDb,
        plugins_dir: &Path,
        id: &PluginId,
        revoked: &RevocationList,
    ) -> Result<Self, String> {
        let snapshot = verified::record(db, id, revoked)?;
        let revision = snapshot.authority.revision;
        let package = verified::verify(snapshot, plugins_dir, id)?;
        Ok(Self { package, revision })
    }

    /// Rechecks current decisions before handing the verified bytes to the guest.
    /// The caller serializes authority mutations with runtime activation.
    ///
    /// # Errors
    /// Refuses stale authority, duplicate activation and guest startup failures.
    pub fn activate(
        self,
        set: &mut PluginSet,
        db: &SynraDb,
        revoked: &RevocationList,
        config: &str,
    ) -> Result<(), String> {
        let id = &self.package.manifest.id;
        if set.contains(id) {
            return Err("plugin already running".into());
        }
        let current = verified::record(db, id, revoked)?;
        if current.authority.revision != self.revision
            || current.version != self.package.version
            || current.manifest != self.package.text
            || current.grants != self.package.grants
        {
            return Err("plugin authority changed during activation".into());
        }
        loader::start(set, self.package, config).map(|_| ())
    }
}
