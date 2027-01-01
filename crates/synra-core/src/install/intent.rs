//! Choose installation constraints and provenance before staging any files.
use std::path::Path;

use super::InstallRefusal;
use synra_registry::RegistrySource;
use synra_store::SynraDb;

#[derive(Clone, Copy)]
pub(crate) enum Intent<'a> {
    Install,
    Replace,
    Review(Origin<'a>),
}

#[derive(Clone, Copy)]
pub(crate) enum Origin<'a> {
    Local(&'a Path),
    /// Explicit local review with a separate overwrite confirmation.
    Manual(&'a Path),
    Registry(&'a RegistrySource),
}

impl Intent<'_> {
    pub(super) fn check(self, db: &SynraDb, id: &str) -> Result<(), InstallRefusal> {
        if matches!(self, Self::Review(_)) {
            // Review binds the version and authority revision after preparation.
            return Ok(());
        }
        let installed = db
            .plugin_is_installed(id)
            .map_err(|error| InstallRefusal::new("record", error.to_string()))?;
        match self {
            Self::Replace if !installed => Err(InstallRefusal::new(
                "update",
                format!("{id} is not installed, so there is nothing to update"),
            )),
            Self::Install if installed => Err(InstallRefusal::new(
                "install",
                format!("{id} is already installed; remove it before installing another copy"),
            )),
            _ => Ok(()),
        }
    }

    pub(super) fn source_note(
        self,
        directory: &Path,
        now_ms: i64,
    ) -> Result<Vec<u8>, InstallRefusal> {
        let source = match self {
            Self::Install | Self::Replace => Origin::Local(directory),
            Self::Review(origin) => origin,
        };
        let note = match source {
            Origin::Local(path) | Origin::Manual(path) => serde_json::json!({
                "path": path.to_string_lossy(), "installedAtMs": now_ms
            }),
            Origin::Registry(registry) => serde_json::json!({
                "registry": registry.url(), "kind": registry.kind(), "installedAtMs": now_ms
            }),
        };
        serde_json::to_vec_pretty(&note)
            .map_err(|error| InstallRefusal::new("write", format!("source.json: {error}")))
    }
}
