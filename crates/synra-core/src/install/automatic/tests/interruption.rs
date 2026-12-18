//! A real child process, a disk-backed SQLite database and signed plugin bytes.
//! Only the synchronization point and simulated staging errors are test-specific.
use std::{
    fs, io,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use synra_store::SynraDb;

use super::{Fixture, UpdatePolicy};
use crate::install::{
    recover_installations,
    writing::faults::{self, Boundary},
};

const ID: &str = "@acme/hello";
const SCENARIO: &str = "SYNRA_TEST_INTERRUPTED_INSTALL";
const ENTRY: &str = "install::automatic::tests::interruption::installer_child";

#[test]
fn installer_child() {
    let Ok(mode) = std::env::var(SCENARIO) else {
        return;
    };
    let root = std::env::current_dir()
        .expect("child directory")
        .join("profile");
    fs::create_dir(&root).expect("exclusive child profile");
    let db = SynraDb::open(&root.join("test.sqlite")).expect("database");
    let mut fixture = Fixture::with_database(root, db);
    if mode.starts_with("first-") {
        faults::stop_at(match mode.as_str() {
            "first-published" => Boundary::Published,
            "first-committed" => Boundary::Committed,
            _ => return,
        });
        fixture.install();
    } else if mode.starts_with("remove-") {
        fixture.install();
        let record = fixture.db.plugin_activation(ID).unwrap().unwrap();
        let digest = synra_plugin_api::manifest_digest(&record.manifest);
        assert!(
            fixture
                .db
                .record_plugin_consent(ID, &[("log:*".into(), true)], true, 3, &digest)
                .unwrap()
        );
        fixture.db.storage_set(ID, "note", "before", 4).unwrap();
        faults::stop_at(match mode.as_str() {
            "remove-staged" => Boundary::RemovalStaged,
            "remove-committed" => Boundary::RemovalCommitted,
            _ => return,
        });
        let id = synra_protocol::PluginId::parse(ID).unwrap();
        let _removed =
            crate::install::uninstall_disabled(&mut fixture.db, &fixture.root.join("plugins"), &id)
                .unwrap();
    } else {
        fixture.install();
        fixture.source("1.1.0", 7, "@acme", false);
        let check = fixture.save_check("1.1.0");
        let update = fixture.prepare(UpdatePolicy::AutoMinor).expect("admitted");
        faults::stop_at(match mode.as_str() {
            "backup" => Boundary::Backup,
            "published" => Boundary::Published,
            "committed" => Boundary::Committed,
            _ => return,
        });
        update.install(&mut fixture.db, &check, 4).expect("upgrade");
    }
}

fn interrupt(mode: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("isolated profile");
    let mut child = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", ENTRY, "--nocapture"])
        .env(SCENARIO, mode)
        .current_dir(root.path())
        .stdout(Stdio::null())
        .spawn()
        .expect("start installer");
    let until = Instant::now() + Duration::from_secs(15);
    let signal = root.path().join("interrupted");
    while !signal.exists() && Instant::now() < until {
        assert!(child.try_wait().expect("child status").is_none(), "{mode}");
        thread::sleep(Duration::from_millis(10));
    }
    let reached = signal.exists();
    child.kill().expect("terminate installer");
    let status = child.wait().expect("reap installer");
    assert!(reached && !status.success(), "did not interrupt {mode}");
    root
}

#[test]
fn interrupted_uninstall_keeps_files_consent_and_storage_in_sync() {
    for (mode, installed) in [("remove-staged", true), ("remove-committed", false)] {
        let temp = interrupt(mode);
        let root = temp.path().join("profile");
        let plugins = root.join("plugins");
        let target = plugins.join("acme+hello");
        let staging = root.join(".install-staging/removing-acme+hello");
        let db = SynraDb::open(&root.join("test.sqlite")).expect("reopen database");
        assert!(staging.join("plugin.wasm").is_file() && !target.exists());
        for _ in 0..2 {
            assert!(recover_installations(&db, &plugins).unwrap().is_empty());
            assert!(!staging.exists());
            assert_eq!(target.exists(), installed);
            let note = db.storage_get(ID, "note").unwrap();
            assert_eq!(note.as_deref(), installed.then_some("before"));
            let record = db.plugin_activation(ID).unwrap();
            assert_eq!(record.is_some(), installed);
            if let Some(record) = record {
                assert!(record.authority.trusted && !record.authority.enabled);
                assert!(record.grants[0].granted);
                crate::plugin::committed_bytes(&target, &record.manifest, &record.version)
                    .expect("restored component matches the database");
            }
            assert_eq!(
                db.publishers().unwrap()[0].trust,
                synra_store::TRUST_TRUSTED
            );
        }
    }
}

#[test]
fn forced_termination_preserves_only_the_committed_version() {
    for (mode, version) in [
        ("first-published", None),
        ("first-committed", Some("1.0.0")),
        ("backup", Some("1.0.0")),
        ("published", Some("1.0.0")),
        ("committed", Some("1.1.0")),
    ] {
        let temp = interrupt(mode);
        let root = temp.path().join("profile");
        let plugins = root.join("plugins");
        let target = plugins.join("acme+hello");
        let staging = root.join(".install-staging");
        let db = SynraDb::open(&root.join("test.sqlite")).expect("reopen database");
        for _ in 0..2 {
            assert!(
                recover_installations(&db, &plugins)
                    .expect("recover")
                    .is_empty(),
                "{mode}"
            );
            assert!(!staging.join("previous-@acme_hello").exists());
            assert!(!staging.join("install-acme+hello.json").exists());
            let publishers = db.publishers().expect("publisher history");
            assert_eq!(publishers.len(), usize::from(version.is_some()), "{mode}");
            if let Some(publisher) = publishers.first() {
                assert_eq!(publisher.publisher_id, "@acme");
                let trust = if mode == "first-committed" {
                    synra_store::TRUST_SEEN
                } else {
                    synra_store::TRUST_TRUSTED
                };
                assert_eq!(publisher.trust, trust);
            }
            let active = db.active_plugin(ID).expect("read version");
            assert_eq!(
                active.as_ref().map(|v| v.version.as_str()),
                version,
                "{mode}"
            );
            assert_eq!(target.exists(), version.is_some(), "{mode}");
            if let Some(record) = db.plugin_activation(ID).expect("activation") {
                crate::plugin::committed_bytes(&target, &record.manifest, &record.version)
                    .expect("files match database");
                assert!(!record.authority.enabled && !record.authority.trusted);
            } else {
                assert!(version.is_none());
            }
        }
    }
}

#[test]
fn staging_errors_leave_the_old_install_and_allow_retry() {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source("1.1.0", 7, "@acme", false);
    let check = fixture.save_check("1.1.0");
    let manifest = fixture.root.join("plugins/acme+hello/manifest.json");
    let old = fs::read(&manifest).expect("installed manifest");
    for error in [io::ErrorKind::PermissionDenied, io::ErrorKind::StorageFull] {
        let update = fixture.prepare(UpdatePolicy::AutoMinor).expect("admitted");
        faults::fail_next_write(error);
        let refusal = update
            .install(&mut fixture.db, &check, 4)
            .expect_err("write failure");
        assert_eq!(refusal.stage, "write");
        assert_eq!(fixture.version(), "1.0.0");
        assert_eq!(fs::read(&manifest).expect("original"), old);
        assert!(!fixture.root.join(".install-staging/@acme_hello.4").exists());
    }
    let retry = fixture.prepare(UpdatePolicy::AutoMinor).expect("retry");
    retry.install(&mut fixture.db, &check, 4).expect("commit");
    assert_eq!(fixture.version(), "1.1.0");
}
