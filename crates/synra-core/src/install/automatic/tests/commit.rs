use super::*;

#[test]
fn revoking_trust_after_preparation_refuses_the_commit() {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source("1.1.0", 7, "@acme", false);
    let check = fixture.save_check("1.1.0");
    let prepared = fixture.prepare(UpdatePolicy::AutoMinor).expect("admitted");
    fixture
        .db
        .set_publisher_trust(
            "@acme",
            &fixture.db.publishers().expect("publishers")[0].fingerprint,
            synra_store::TRUST_REVOKED,
            4,
        )
        .expect("revoke");
    assert_eq!(
        prepared
            .install(&mut fixture.db, &check, 5)
            .expect_err("refused")
            .stage,
        "update-policy"
    );
    assert_eq!(fixture.version(), "1.0.0");
}

#[test]
fn unsigned_updates_and_replacing_the_installed_version_are_refused() {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source("1.1.0", 7, "@acme", false);
    std::fs::remove_file(fixture.root.join("source/signature.json")).expect("unsigned");
    assert_eq!(
        fixture
            .prepare(UpdatePolicy::AutoAll)
            .expect_err("unsigned")
            .stage,
        "update-policy"
    );
    fixture.source("1.1.0", 7, "@acme", false);
    let check = fixture.save_check("1.1.0");
    let prepared = fixture.prepare(UpdatePolicy::AutoAll).expect("admitted");
    fixture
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
        .expect("replacement");
    assert!(prepared.install(&mut fixture.db, &check, 5).is_err());
    assert_eq!(fixture.version(), "1.0.1");
}

#[test]
fn a_superseded_check_cannot_commit_even_when_its_version_and_time_match() {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source("1.1.0", 7, "@acme", false);
    let check = fixture.save_check("1.1.0");
    let prepared = fixture.prepare(UpdatePolicy::AutoAll).expect("admitted");
    let installed_manifest = fixture.root.join("plugins/acme+hello/manifest.json");
    let old_bytes = std::fs::read(&installed_manifest).expect("installed manifest");

    let replacement = fixture.save_check("1.1.0");
    let error = prepared
        .install(&mut fixture.db, &check, 4)
        .expect_err("stale check");
    assert_eq!(error.stage, "record");
    assert_eq!(fixture.version(), "1.0.0");
    assert_eq!(
        std::fs::read(installed_manifest).expect("restored manifest"),
        old_bytes
    );
    assert!(
        fixture
            .db
            .is_plugin_update_check_current(&replacement)
            .expect("current check")
    );
}

#[test]
fn changing_the_installed_manifest_cannot_hide_an_added_capability() {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source("1.1.0", 7, "@acme", true);
    let text = std::fs::read_to_string(fixture.root.join("source/manifest.json")).unwrap();
    let altered = text.replace("1.1.0", "1.0.0");
    std::fs::write(
        fixture.root.join("plugins/acme+hello/manifest.json"),
        altered,
    )
    .unwrap();
    let error = fixture.prepare(UpdatePolicy::AutoAll).unwrap_err();
    assert!(error.reason.contains("manifest changed"));
    assert_eq!(fixture.version(), "1.0.0");
}
