use super::migrated;
use crate::records::SyncLogRow;

#[test]
fn a_sync_record_round_trips() {
    let db = migrated();
    db.record_sync("@acme/chat", "device-b", "1.2.0", "sha256-abc", 2_000)
        .expect("records");

    let rows = db.sync_records().expect("reads");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].plugin_id, "@acme/chat");
    assert_eq!(rows[0].peer_device, "device-b");
    assert_eq!(rows[0].version, "1.2.0");
    assert_eq!(rows[0].digest, "sha256-abc");
    assert_eq!(rows[0].synced_at_ms, 2_000);
}

#[test]
fn a_second_round_for_the_same_peer_corrects_the_row_rather_than_adding_one() {
    // ★ 表的主键是 (plugin_id, peer_device)，而这是正确的形状：这张表回答「对端已经有了吗」，
    // 而一台设备两行会让这个问题有两个答案。同步的历史是 `plugin_sync::SyncRecord` 的事。
    let db = migrated();
    db.record_sync("@acme/chat", "device-b", "1.0.0", "sha256-old", 1_000)
        .expect("first");
    db.record_sync("@acme/chat", "device-b", "1.1.0", "sha256-new", 2_000)
        .expect("second");

    let rows = db.sync_records().expect("reads");
    assert_eq!(rows.len(), 1, "a second round added a row: {rows:?}");
    assert_eq!(rows[0].version, "1.1.0");
    assert_eq!(rows[0].digest, "sha256-new");
    assert_eq!(rows[0].synced_at_ms, 2_000);

    // 而另一台设备是另一行，所以「谁已经有了」仍然是一台一行。
    db.record_sync("@acme/chat", "device-c", "1.1.0", "sha256-new", 2_500)
        .expect("third");
    assert_eq!(db.sync_records().expect("reads").len(), 2);
}

#[test]
fn a_missing_package_only_clears_the_requested_device_and_plugin() {
    let db = migrated();
    for (peer, plugin) in [
        ("b", "@acme/chat"),
        ("b", "@acme/other"),
        ("c", "@acme/chat"),
    ] {
        db.record_sync(plugin, peer, "1.0.0", "sha256-old", 1_000)
            .expect("record");
    }
    db.forget_synced_plugin("@acme/chat", "b").expect("forget");
    db.forget_synced_plugin("@acme/chat", "b")
        .expect("idempotent");
    let rows = db.sync_records().expect("records");
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|row| row.peer_device == "b" && row.plugin_id == "@acme/other")
    );
    assert!(
        rows.iter()
            .any(|row| row.peer_device == "c" && row.plugin_id == "@acme/chat")
    );
}

#[test]
fn updating_one_installed_package_preserves_unrelated_rows() {
    let db = migrated();
    db.record_sync("@acme/chat", "b", "1", "a", 1)
        .expect("record");
    db.record_sync("@acme/news", "b", "2", "b", 2)
        .expect("record");
    db.record_sync("@acme/chat", "b", "3", "c", 3)
        .expect("update");
    let rows = db.sync_records().expect("records");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].version, "3");
    assert_eq!(rows[1].version, "2");
}

fn a_log_row(sync_id: &str, plugin: &str, started_at_ms: i64, finished: bool) -> SyncLogRow {
    SyncLogRow {
        sync_id: sync_id.to_owned(),
        plugin_id: plugin.to_owned(),
        peer_device: "device-b".to_owned(),
        started_at_ms,
        finished_at_ms: if finished {
            Some(started_at_ms + 500)
        } else {
            None
        },
        document: format!("{{\"syncId\":\"{sync_id}\"}}"),
    }
}

#[test]
fn a_round_is_recorded_and_read_back_newest_first() {
    let db = migrated();
    db.record_sync_log(&a_log_row("sync-1", "@acme/chat", 1_000, true))
        .expect("first");
    db.record_sync_log(&a_log_row("sync-2", "@acme/chat", 2_000, true))
        .expect("second");

    let rows = db.sync_log(None, 10).expect("reads");
    assert_eq!(rows.len(), 2, "{rows:?}");
    // 最新在前：历史页面看的是刚刚发生了什么，而不是最早发生了什么。
    assert_eq!(rows[0].sync_id, "sync-2");
    assert_eq!(rows[1].sync_id, "sync-1");
    assert_eq!(rows[0].document, "{\"syncId\":\"sync-2\"}");
    // 以及 `limit` 真的限制住。
    assert_eq!(db.sync_log(None, 1).expect("reads").len(), 1);
}

#[test]
fn a_round_that_is_still_running_has_no_finish_time() {
    // 可空列不能用 `required`：没有结束时间是**事实**，不是缺陷 —— 一轮同步在开始时先写一行。
    let db = migrated();
    db.record_sync_log(&a_log_row("sync-1", "@acme/chat", 1_000, false))
        .expect("started");

    let rows = db.sync_log(None, 10).expect("reads");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].finished_at_ms, None);
    assert!(rows[0].document.contains("sync-1"));
}

#[test]
fn finishing_a_round_corrects_its_row_rather_than_adding_one() {
    // ★ 一轮写两次：开始时一次、结束时一次 —— 而第二次是**同一轮**，不是第二轮。
    // 两行会让历史把一轮显示两遍，其中一遍说它从未结束。
    let db = migrated();
    db.record_sync_log(&a_log_row("sync-1", "@acme/chat", 1_000, false))
        .expect("started");
    db.record_sync_log(&a_log_row("sync-1", "@acme/chat", 1_000, true))
        .expect("finished");

    let rows = db.sync_log(None, 10).expect("reads");
    assert_eq!(rows.len(), 1, "finishing added a row: {rows:?}");
    assert_eq!(rows[0].finished_at_ms, Some(1_500));
}

#[test]
fn the_history_can_be_asked_about_one_plugin() {
    // 这两个问题是历史页面真正要问的，所以它们是列；其余在 document 里，不必为查一次而解析每一行。
    let db = migrated();
    db.record_sync_log(&a_log_row("sync-1", "@acme/chat", 1_000, true))
        .expect("chat");
    db.record_sync_log(&a_log_row("sync-2", "@acme/notes", 2_000, true))
        .expect("notes");

    let chat = db.sync_log(Some("@acme/chat"), 10).expect("reads");
    assert_eq!(chat.len(), 1, "{chat:?}");
    assert_eq!(chat[0].plugin_id, "@acme/chat");
    assert_eq!(db.sync_log(None, 10).expect("reads").len(), 2);
}
