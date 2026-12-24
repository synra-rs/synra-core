use super::{LOCAL, PEER, connected, link_with_timeout};
use crate::{Inbound, PeerLink};
use std::{thread, time::Duration};

fn pair() -> (PeerLink, PeerLink) {
    let (a, b) = connected();
    let bound = Duration::from_secs(4);
    (
        link_with_timeout(a, LOCAL, PEER, bound),
        link_with_timeout(b, PEER, LOCAL, bound),
    )
}

fn keys() -> ([u8; 64], [u8; 64]) {
    let (mut a, mut b) = pair();
    let second = thread::spawn(move || b.enroll(false, b"pair"));
    let (code, ours) = a.enroll(true, b"pair").expect("caller");
    let (shown, theirs) = second.join().expect("thread").expect("peer");
    assert_eq!(code, shown);
    (ours, theirs)
}

#[test]
fn paired_channel_transfers_large_frames_in_both_directions() {
    let (ours, theirs) = keys();
    let (mut a, mut b) = pair();
    let receiver = thread::spawn(move || {
        b.authenticate(false, &theirs).expect("known peer");
        let Inbound::Block { chunk_id, data } = b.receive_inbound().expect("receive") else {
            panic!("expected a block")
        };
        assert_eq!(chunk_id, 1);
        assert_eq!(data.as_ref(), vec![42; 170_000]);
        b.send_chunk(2, b"received").expect("receipt");
    });
    a.authenticate(true, &ours).expect("known peer");
    a.send_chunk(1, &vec![42; 170_000]).expect("send");
    assert!(matches!(
        a.receive_inbound(),
        Ok(Inbound::Block { chunk_id: 2, .. })
    ));
    receiver.join().expect("thread");
}

#[test]
fn new_pairing_rejects_the_previous_channel_even_for_identical_device_ids() {
    let (old, _) = keys();
    let (_, current) = keys();
    let (mut a, mut b) = pair();
    let receiver = thread::spawn(move || b.authenticate(false, &current));
    assert!(a.authenticate(true, &old).is_none());
    assert!(receiver.join().expect("thread").is_none());
}
