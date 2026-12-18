//! Shared signed package fixture for update policy and commit checks.
mod commit;
mod interruption;
mod manual;
mod policy;

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use std::sync::Arc;
use synra_plugin_api::publisher::{Digests, SigningSubject};
use synra_store::{PluginUpdateCheck, PluginVersionRecord};

struct Fixture {
    root: PathBuf,
    db: synra_store::SynraDb,
    backend: Backend,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("synra-automatic-{}-{unique}", std::process::id()));
        Self::with_database(
            root,
            synra_store::SynraDb::open_in_memory().expect("database"),
        )
    }

    fn with_database(root: PathBuf, mut db: synra_store::SynraDb) -> Self {
        db.migrate().expect("schema");
        let backend = Backend::new(Arc::new(synra_plugin_host::ScriptedBackend::new()));
        let fixture = Self { root, db, backend };
        fixture.source("1.0.0", 7, "@acme", false);
        fixture
    }

    fn install(&mut self) {
        crate::install::from_directory(
            &mut self.db,
            &self.backend,
            &self.root.join("plugins"),
            &self.root.join("source"),
            1,
            HostFacts::headless(),
        )
        .expect("first install");
        let fingerprint = self.db.publishers().expect("publishers")[0]
            .fingerprint
            .clone();
        self.db
            .set_publisher_trust("@acme", &fingerprint, synra_store::TRUST_TRUSTED, 2)
            .expect("trust");
    }

    fn source(&self, version: &str, seed: u8, publisher: &str, new_permission: bool) {
        let source = self.root.join("source");
        std::fs::create_dir_all(&source).expect("source");
        let caps = if new_permission {
            serde_json::json!([{"cap":"log:*"}, {"cap":"device:send:*"}])
        } else {
            serde_json::json!([{"cap":"log:*"}])
        };
        let manifest = serde_json::json!({
            "id":"@acme/hello", "version":version, "title":"Hello", "publisher":{"id":publisher},
            "sdk":{"min":"0.1.0"}, "wit":synra_plugin_host::host_world(), "capabilities":caps,
            "runtime":{"headless":{"artifact":"plugin.wasm", "stateful":false}}
        })
        .to_string();
        let wasm_bytes = synra_testkit::component::inert_component().expect("a valid component");
        let wasm = wasm_bytes.as_slice();
        let mut artifacts = Digests::new();
        artifacts.insert(
            "plugin.wasm",
            crate::transfer::ObjectDigest::of(wasm).as_sri().to_string(),
        );
        let subject = SigningSubject {
            manifest: synra_plugin_api::manifest_digest(&manifest),
            artifacts,
        };
        let key = SigningKey::from_bytes(&[seed; 32]);
        let document = serde_json::json!({
            "version":1, "publisher":{"id":publisher}, "algorithm":"ed25519", "signedAt":"2026-10-22T00:00:00Z",
            "pubkey":STANDARD.encode(key.verifying_key().as_bytes()),
            "subject":{"manifest":subject.manifest, "artifacts":subject.artifacts.iter().collect::<std::collections::BTreeMap<_,_>>()},
            "signature":STANDARD.encode(key.sign(&subject.canonical_bytes()).to_bytes())
        });
        std::fs::write(source.join("manifest.json"), manifest).expect("manifest");
        std::fs::write(source.join("plugin.wasm"), wasm).expect("wasm");
        std::fs::write(source.join("signature.json"), document.to_string()).expect("signature");
    }

    fn prepare(&self, policy: UpdatePolicy) -> Result<PreparedUpdate, InstallRefusal> {
        prepare_automatic_update(
            &self.db,
            &self.backend,
            &self.root.join("plugins"),
            &self.root.join("source"),
            3,
            HostFacts::headless(),
            policy,
        )
    }

    fn version(&self) -> String {
        self.db
            .active_plugin("@acme/hello")
            .expect("version")
            .expect("installed")
            .version
    }

    fn save_check(&self, version: &str) -> PluginUpdateCheck {
        let check = PluginUpdateCheck {
            plugin_id: "@acme/hello".to_owned(),
            current_version: self.version(),
            checked_at_ms: 3,
            request_order: self
                .db
                .begin_plugin_update_check()
                .expect("reserve request"),
            registry: None,
            available_version: Some(version.to_owned()),
            added_capabilities: Vec::new(),
            attempts: 0,
            retry_at_ms: None,
        };
        assert!(
            self.db
                .save_plugin_update_check(&check)
                .expect("save check")
        );
        check
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
