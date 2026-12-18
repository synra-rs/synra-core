use super::*;

#[test]
fn manual_replacements_keep_verified_bytes_and_recheck_version_and_revocation() {
    for reason in ["source", "version", "revocation"] {
        let mut fixture = Fixture::new();
        fixture.source("1.1.0-rc.2", 7, "@acme", false);
        fixture.install();
        fixture.source("1.1.0-rc.10", 7, "@acme", false);
        let prepared = crate::install::prepare_replacement(
            &fixture.db,
            &fixture.backend,
            &fixture.root.join("plugins"),
            &fixture.root.join("source"),
            3,
            HostFacts::headless(),
        )
        .expect("prepared manual update");
        match reason {
            "source" => std::fs::write(
                fixture.root.join("source/plugin.wasm"),
                b"corrupt after verification",
            )
            .expect("changed source"),
            "version" => fixture
                .db
                .record_plugin_version(&PluginVersionRecord {
                    plugin_id: "@acme/hello",
                    version: "1.0.1",
                    artifact: "plugin.wasm",
                    digest: "digest",
                    manifest: "{}",
                    installed_ms: 4,
                    ..Default::default()
                })
                .expect("different installed version"),
            _ => {
                fixture
                    .db
                    .set_publisher_trust(
                        "@acme",
                        &fixture.db.publishers().expect("publishers")[0].fingerprint,
                        synra_store::TRUST_REVOKED,
                        4,
                    )
                    .expect("revoke");
            }
        }
        let outcome = prepared.install(&mut fixture.db, 5);
        if reason == "source" {
            assert!(outcome.is_ok());
            assert_eq!(
                std::fs::read(fixture.root.join("plugins/acme+hello/plugin.wasm"))
                    .expect("installed bytes"),
                synra_testkit::component::inert_component().expect("a valid component")
            );
            assert_eq!(fixture.version(), "1.1.0-rc.10");
        } else {
            assert!(outcome.is_err());
            assert_ne!(fixture.version(), "1.1.0-rc.10");
        }
    }
}
