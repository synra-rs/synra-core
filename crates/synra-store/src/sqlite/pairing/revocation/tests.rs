use super::{Paired, SynraDb};

fn channel() -> (SynraDb, Paired) {
    let mut db = SynraDb::open_in_memory().unwrap();
    db.migrate().unwrap();
    let peer = Paired {
        device_id: "11111111-1111-4111-8111-111111111111".into(),
        display_name: "Peer".into(),
        platform: "desktop".into(),
        features: "[]".into(),
        address: None,
        paired_at_ms: 5,
    };
    assert!(db.insert_channel_pair(&peer, Some(&[1; 64])).unwrap());
    (db, peer)
}

#[test]
fn failed_enqueue_keeps_the_channel_and_stale_receipts_cannot_clear_new_notices() {
    let (db, peer) = channel();
    let id = &peer.device_id;
    assert!(db.revoke_channel(id, &[1; 64], Some(("bad", &[]))).is_err());
    assert!(db.channel_keys(id).unwrap().is_some());
    assert!(
        db.revoke_channel(id, &[1; 64], Some(("first", &[7])))
            .unwrap()
    );
    assert!(db.channel_keys(id).unwrap().is_none());
    assert!(db.insert_channel_pair(&peer, Some(&[2; 64])).unwrap());
    assert!(db.pending_revocation(id).unwrap().is_none());
    assert!(
        db.revoke_channel(id, &[2; 64], Some(("second", &[8])))
            .unwrap()
    );
    db.acknowledge_revocation(id, "first").unwrap();
    assert_eq!(
        db.pending_revocation(id).unwrap(),
        Some(("second".into(), vec![8]))
    );
    db.acknowledge_revocation(id, "second").unwrap();
    assert!(db.pending_revocations().unwrap().is_empty());
}

#[test]
fn old_channel_cannot_remove_or_replace_a_new_channel_or_a_block() {
    let (db, peer) = channel();
    let id = &peer.device_id;
    assert!(db.replace_channel_pair(&peer, &[1; 64], &[2; 64]).unwrap());
    assert!(!db.revoke_channel(id, &[1; 64], None).unwrap());
    assert!(!db.replace_channel_pair(&peer, &[1; 64], &[3; 64]).unwrap());
    db.block_device(&peer).unwrap();
    assert!(!db.revoke_channel(id, &[2; 64], None).unwrap());
    assert!(!db.replace_channel_pair(&peer, &[2; 64], &[3; 64]).unwrap());
    assert!(db.paired_device(id).unwrap().unwrap().blocked);
}
