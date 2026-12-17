use super::*;
use crate::Paired;

const ID: &str = "@example/probe";

fn permits(rows: &[PluginGrantRow]) -> bool {
    rows.iter()
        .any(|r| r.capability == "device:list" && r.granted)
}

fn setup(db: &mut SynraDb) {
    db.migrate().unwrap();
    db.insert_plugin(ID, true, true, "installed", 1, 1).unwrap();
    db.record_grants(ID, &[("device:list".to_owned(), true)], 1, "digest")
        .unwrap();
}

fn pair(name: &str) -> Paired {
    Paired {
        device_id: name.to_owned(),
        display_name: name.to_owned(),
        platform: "android".to_owned(),
        address: Some("192.0.2.1:8080".to_owned()),
        features: "[]".to_owned(),
        paired_at_ms: 2,
    }
}

#[test]
fn a_denial_an_empty_list_and_a_failed_read_are_distinct() {
    let mut db = SynraDb::open_in_memory().unwrap();
    setup(&mut db);
    assert_eq!(db.plugin_devices(ID, permits).unwrap(), Some(vec![]));
    db.pair_device(&pair("Phone")).unwrap();
    db.block_device(&pair("Blocked")).unwrap();
    assert_eq!(
        db.plugin_devices(ID, permits).unwrap(),
        Some(vec![PluginDeviceRow {
            device_id: "Phone".into(),
            display_name: "Phone".into(),
            platform: "android".into()
        }])
    );
    assert!(
        db.plugin_devices("@another/user", permits)
            .unwrap()
            .is_none()
    );
    db.set_plugin_enabled(ID, false, 3).unwrap();
    assert!(db.plugin_devices(ID, permits).unwrap().is_none());
    db.set_plugin_enabled(ID, true, 4).unwrap();
    db.connection
        .execute("DROP TABLE paired_devices", [])
        .unwrap();
    assert!(db.plugin_devices(ID, permits).is_err());
    assert!(db.plugin_devices(ID, |_| false).unwrap().is_none());
}

#[test]
fn a_second_connection_cannot_mix_old_grants_with_new_pairings() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("devices.sqlite");
    let mut writer = SynraDb::open(&path).unwrap();
    setup(&mut writer);
    let reader = SynraDb::open(&path).unwrap();

    let view = reader
        .plugin_devices(ID, |grants| {
            writer
                .record_grants(ID, &[("device:list".to_owned(), false)], 2, "digest")
                .unwrap();
            writer.pair_device(&pair("Hidden")).unwrap();
            permits(grants)
        })
        .unwrap();
    assert_eq!(view, Some(vec![]));
    assert!(reader.plugin_devices(ID, permits).unwrap().is_none());
}
