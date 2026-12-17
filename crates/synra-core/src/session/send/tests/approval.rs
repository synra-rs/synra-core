use super::*;

#[test]
fn interactive_review_sends_no_bytes_on_silence_or_unrelated_or_nonempty_progress() {
    for case in ["silence", "trace", "bitmap", "bytes", "blocks", "transfer"] {
        let root = tempfile::tempdir().unwrap();
        let mut sender = sender(&root, 4096);
        let id = sender.transfer_id();
        let (mut local, mut peer) = links();
        let mut options = options();
        options.interactive_review = true;
        options.idle_timeout = Duration::from_millis(200);
        if case != "silence" {
            let progress = TransferProgress {
                transfer_id: if case == "transfer" {
                    synra_protocol::TransferId::new()
                } else {
                    id
                },
                received: vec![u8::from(case == "bitmap")],
                total_blocks: if case == "blocks" { 1 } else { 4 },
                bytes_received: u64::from(case == "bytes"),
            };
            let trace = if case == "trace" {
                TraceId::new()
            } else {
                options.trace_id
            };
            let frame = envelope_for(
                Message::Progress,
                peer.local(),
                peer.peer(),
                trace,
                123,
                &progress,
            )
            .unwrap();
            peer.send(&frame).unwrap();
        }
        let result = send_prepared(&mut local, &mut sender, options, || false, |_| {});
        assert!(result.is_err(), "{case}");
        assert!(!sender.has_sent(0), "{case}");
        assert_eq!(
            peer.receive().unwrap().event.as_str(),
            Message::Request.name()
        );
    }
}
