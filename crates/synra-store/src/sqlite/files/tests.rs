use super::*;
use crate::PluginSigner;

const A: &str = "@test/photos";
const B: &str = "@test/files";

fn database() -> SynraDb {
    let mut db = SynraDb::open_in_memory().unwrap();
    db.migrate().unwrap();
    db.insert_plugin(A, true, true, "active", 1, 1).unwrap();
    db.insert_plugin(B, true, true, "active", 1, 1).unwrap();
    db
}

fn activate(db: &SynraDb, plugin: &str, signer: Option<&str>, version: &str) -> FileScope {
    db.record_plugin_version(&PluginVersionRecord {
        plugin_id: plugin,
        version,
        signer: signer.map(|key| PluginSigner {
            publisher_id: "publisher",
            fingerprint: key,
            pubkey: "key",
        }),
        ..Default::default()
    })
    .unwrap();
    let rev = db.plugin_authority(plugin).unwrap().unwrap().revision;
    db.file_scope(plugin, rev).unwrap()
}

fn file(bytes: u64) -> FileRecord {
    FileRecord {
        id: RequestId::new(),
        task: RequestId::new(),
        name: "same.txt".into(),
        bytes,
        source: None,
        created_ms: 1,
    }
}

#[test]
fn only_the_same_signer_and_plugin_keep_files_on_upgrade() {
    let db = database();
    let first = activate(&db, A, Some("one"), "1");
    let item = file(42);
    let ticket = db.reserve_file(first, &item).unwrap();
    db.publish_file(first, ticket).unwrap();
    let other = activate(&db, B, Some("one"), "1");
    assert!(db.file_page(other, None).unwrap().items.is_empty());
    assert!(db.file_info(other, item.id).is_err());
    assert!(db.begin_file_removal(other, item.id).is_err());
    let next = activate(&db, A, Some("one"), "2");
    assert_eq!(first.space(), next.space());
    assert!(db.file_info(first, item.id).is_err());
    assert_eq!(db.file_info(next, item.id).unwrap(), item);
    let changed = activate(&db, A, Some("two"), "3");
    assert_ne!(changed.space(), first.space());
    assert!(db.file_info(changed, item.id).is_err());
}

#[test]
fn unsigned_reinstall_does_not_inherit_storage() {
    let mut db = database();
    let original = activate(&db, A, None, "1");
    db.remove_plugin(A).unwrap();
    assert!(db.file_page(original, None).is_err());
    db.insert_plugin(A, true, true, "active", 1, 1).unwrap();
    let new = activate(&db, A, None, "1");
    assert_ne!(new.space(), original.space());
}

#[test]
fn reservation_is_invisible_and_revocation_blocks_publication() {
    let db = database();
    let scope = activate(&db, A, None, "1");
    let other = activate(&db, B, None, "1");
    let item = file(MAX_BYTES);
    let ticket = db.reserve_file(scope, &item).unwrap();
    assert!(db.file_page(scope, None).unwrap().items.is_empty());
    assert!(matches!(
        db.reserve_file(scope, &file(1)),
        Err(FileError::Quota)
    ));
    assert!(db.publish_file(other, ticket).is_err());
    db.set_plugin_enabled(A, false, 2).unwrap();
    assert!(db.publish_file(scope, ticket).is_err());
    db.set_plugin_enabled(A, true, 3).unwrap();
    let rev = db.plugin_authority(A).unwrap().unwrap().revision;
    let enabled = db.file_scope(A, rev).unwrap();
    assert!(db.publish_file(enabled, ticket).is_err());
    assert_eq!(db.pending_files(None).unwrap().len(), 1);
    assert!(db.finish_file_cleanup(ticket).unwrap());
    assert!(!db.finish_file_cleanup(ticket).unwrap());
}

#[test]
fn repeated_task_cannot_publish_twice_and_deletion_is_recoverable() {
    let db = database();
    let scope = activate(&db, A, None, "1");
    let item = file(0);
    let ticket = db.reserve_file(scope, &item).unwrap();
    db.publish_file(scope, ticket).unwrap();
    assert!(db.publish_file(scope, ticket).is_err());
    assert!(!db.finish_file_cleanup(ticket).unwrap());
    assert!(
        db.reserve_file(
            scope,
            &FileRecord {
                id: RequestId::new(),
                ..item.clone()
            }
        )
        .is_err()
    );
    assert!(db.pending_files(None).unwrap().is_empty());
    let remove = db.begin_file_removal(scope, item.id).unwrap();
    assert_eq!(db.pending_files(None).unwrap(), vec![remove]);
    assert!(db.file_info(scope, item.id).is_err());
    assert!(db.finish_file_cleanup(remove).unwrap());
}

#[test]
fn exclusive_cursor_keeps_same_named_files_distinct() {
    let db = database();
    let scope = activate(&db, A, None, "1");
    let mut ids = Vec::new();
    for _ in 0..=PAGE_SIZE {
        let item = file(2);
        let ticket = db.reserve_file(scope, &item).unwrap();
        db.publish_file(scope, ticket).unwrap();
        ids.push(item.id);
    }
    ids.sort_unstable();
    ids.reverse();
    let first = db.file_page(scope, None).unwrap();
    assert_eq!(first.items.len(), usize::from(PAGE_SIZE));
    let second = db.file_page(scope, first.next).unwrap();
    assert_eq!(second.next, None);
    let all: Vec<_> = first
        .items
        .into_iter()
        .chain(second.items)
        .map(|item| item.id)
        .collect();
    assert_eq!(all, ids);
}

#[test]
fn restart_recovers_only_unfinished_files_and_never_grants_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("files.db");
    let mut db = SynraDb::open(&path).unwrap();
    db.migrate().unwrap();
    db.insert_plugin(A, true, true, "active", 1, 1).unwrap();
    let scope = activate(&db, A, None, "1");
    let saved = file(17);
    let done = db.reserve_file(scope, &saved).unwrap();
    db.publish_file(scope, done).unwrap();
    let partial = db.reserve_file(scope, &file(1)).unwrap();
    drop(db);

    let db = SynraDb::open(&path).unwrap();
    let reopened = db.file_scope(A, scope.revision).unwrap();
    let pending = db.pending_files(None).unwrap();
    assert_eq!(pending.len(), 1);
    let abandoned = pending.first().copied().unwrap();
    assert_eq!(abandoned.id(), partial.id());
    assert!(db.publish_file(reopened, abandoned).is_err());
    assert!(db.finish_file_cleanup(abandoned).unwrap());
    assert_eq!(db.file_page(reopened, None).unwrap().items, vec![saved]);
}
