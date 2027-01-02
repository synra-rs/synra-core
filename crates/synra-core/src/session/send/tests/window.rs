use super::*;

#[test]
fn single_block_acks_preserve_holes_and_never_count_duplicates() {
    use super::super::{acknowledgements::Acknowledgements, control::BlockAck};

    let root = tempfile::tempdir().unwrap();
    let mut sender = sender(&root, 2049);
    let transfer_id = sender.transfer_id();
    let mut acks = Acknowledgements::new(3);
    let ack = |block| BlockAck { transfer_id, block };
    sender.mark_sent(0);
    sender.mark_sent(1);
    assert!(acks.block(&sender, &ack(2)).is_err());
    assert!(acks.block(&sender, &ack(u32::MAX)).is_err());
    acks.block(&sender, &ack(1)).unwrap();
    acks.block(&sender, &ack(1)).unwrap();
    assert_eq!(acks.count, 1);
    assert!(!acks.bitmap.contains(0));
    assert_eq!(acks.highest, Some(1));
    let regressed = TransferProgress {
        transfer_id,
        received: vec![1],
        total_blocks: 3,
        bytes_received: 1024,
    };
    assert!(acks.snapshot(&sender, regressed).is_err());
    acks.block(&sender, &ack(0)).unwrap();
    assert_eq!(acks.highest, Some(1));
    assert_eq!(acks.count, 2);
}

#[test]
fn backpressure_and_a_dropped_block_do_not_break_the_bounded_window() {
    let root = tempfile::tempdir().unwrap();
    let length = 100 * 1024 + 7;
    let mut sender = sender(&root, length);
    let (mut local, mut peer) = links();
    let options = options();
    let mut progress = Vec::new();
    let destination = root.path().join("received.bin");
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let proposal = peer.receive().unwrap();
            let mut receiver =
                Receiving::accept(&proposal, &destination, proposal.trace_id).unwrap();
            // Intentionally omit one frame after decoding it, then drive the real receiving flow.
            assert!(matches!(
                peer.receive_inbound().unwrap(),
                Inbound::Block { chunk_id: 0, .. }
            ));
            loop {
                match receiver.absorb(&mut peer, 123, options.deadline).unwrap() {
                    Received::Block { .. } => {
                        report_progress(&mut peer, receiver.receiver(), options.trace_id, 123)
                            .unwrap();
                    }
                    Received::Verified { .. } => break,
                    other => panic!("unexpected receiver state: {other:?}"),
                }
            }
        });
        let events = send_prepared(
            &mut local,
            &mut sender,
            options,
            || false,
            |acknowledged| progress.push(acknowledged),
        )
        .unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, SessionEvent::Verified { .. }))
        );
        let repaired: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                SessionEvent::Resend { missing, .. } => Some(missing.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(repaired, vec![0]);
        worker.join().unwrap();
    });
    let final_progress = progress.last().unwrap();
    assert_eq!(final_progress.blocks, 101);
    assert_eq!(final_progress.bytes, length as u64);
    assert!(
        progress
            .windows(2)
            .all(|pair| pair[0].blocks < pair[1].blocks && pair[0].bytes < pair[1].bytes)
    );
    assert_eq!(std::fs::read(destination).unwrap(), vec![9; length]);
}

#[test]
fn a_peer_cannot_open_the_window_by_acknowledging_unsent_blocks() {
    let root = tempfile::tempdir().unwrap();
    let mut sender = sender(&root, (WINDOW_BLOCKS + 1) * 1024);
    let id = sender.transfer_id();
    let (mut local, mut peer) = links();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            peer.receive().unwrap();
            for _ in 0..WINDOW_BLOCKS {
                peer.receive_inbound().unwrap();
            }
            peer.set_read_timeout(Some(Duration::from_millis(20)));
            assert!(
                matches!(peer.receive_inbound(), Err(crate::LinkError::TimedOut)),
                "the sender must wait instead of opening another window"
            );
            let total = u32::try_from(WINDOW_BLOCKS + 1).unwrap();
            let progress = TransferProgress {
                transfer_id: id,
                received: ProgressBitmap::full(total).as_bytes().to_vec(),
                total_blocks: total,
                bytes_received: u64::from(total) * 1024,
            };
            let reply = envelope_for(
                Message::Progress,
                peer.local(),
                peer.peer(),
                TraceId::new(),
                0,
                &progress,
            )
            .unwrap();
            peer.send(&reply).unwrap();
        });
        assert!(matches!(
            send_prepared(&mut local, &mut sender, options(), || false, |_| {}),
            Err(SessionError::BadProgress(_))
        ));
        worker.join().unwrap();
    });
}
