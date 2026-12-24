//! Exercise the ordering of verification, publication and the final wire reply.
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use synra_protocol::handshake::Agreed;
use synra_protocol::ids::{DeviceId, TraceId};
use synra_protocol::session::{TransferAbort, TransferAbortReason};

use super::IncomingTransfer;
use crate::link::{PeerLink, memory::MemoryStream};
use crate::peer::Flags;
use crate::test_support::temp_dir;
use crate::transfer::{TransferError, TransferSender};
use crate::{LinkError, Message, SessionError, classify, complete, propose};

fn proposal(root: &Path) -> (PeerLink, IncomingTransfer) {
    let (near, far) = MemoryStream::pair();
    let (a, b) = (DeviceId::new(), DeviceId::new());
    let agreed = Agreed {
        common: vec![],
        missing_required: vec![],
    };
    let mut sender = PeerLink::new(near, a, b, agreed.clone(), Flags::production());
    let mut link = PeerLink::new(far, b, a, agreed, Flags::production());
    let source = root.join("source.txt");
    std::fs::write(&source, b"stored").expect("source");
    let transfer = TransferSender::open(&source, 1024).expect("open");
    let trace = TraceId::new();
    propose(&mut sender, &transfer, trace, 0).expect("propose");
    let envelope = link.receive().expect("request");
    let request =
        serde_json::from_str(envelope.payload.as_ref().expect("payload").get()).expect("metadata");
    sender.send_chunk(0, b"stored").expect("block");
    complete(&mut sender, &transfer, trace, 0).expect("complete");
    let incoming = IncomingTransfer {
        link,
        envelope,
        request,
        address: ([127, 0, 0, 1], 47000).into(),
    };
    (sender, incoming)
}

fn read_progress(sender: &mut PeerLink) {
    assert_eq!(
        classify(&sender.receive().expect("progress")),
        Some(Message::Progress)
    );
}

#[test]
fn failed_publication_reports_io_without_leaking_the_local_error() {
    for kind in [ErrorKind::StorageFull, ErrorKind::PermissionDenied] {
        let root = temp_dir("publish-failed");
        let (mut sender, incoming) = proposal(root.path());
        let target = root.path().join("private.txt");
        let failure = incoming.receive(
            &target,
            || 0,
            |_| {},
            |_| {
                assert!(target.is_file());
                Err::<(), _>(std::io::Error::new(kind, "private details"))
            },
        );
        let Err(SessionError::Transfer(TransferError::Write { kind: actual, .. })) = failure else {
            panic!("publication failure lost its storage category");
        };
        assert_eq!(actual, kind);
        read_progress(&mut sender);
        let reply = sender.receive().expect("abort");
        assert_eq!(classify(&reply), Some(Message::Abort));
        let raw = reply.payload.as_ref().expect("reason").get();
        assert!(!raw.contains("private"));
        let abort: TransferAbort = serde_json::from_str(raw).expect("abort");
        assert_eq!(abort.reason, TransferAbortReason::IoError);
    }
}

#[cfg(windows)]
#[test]
fn windows_refuses_a_read_only_destination_before_any_block_is_acknowledged() {
    let root = temp_dir("read-only");
    let (mut sender, incoming) = proposal(root.path());
    let target = root.path().join("protected.txt");
    std::fs::write(&target, "keep").expect("fixture");
    let original = target.metadata().expect("metadata").permissions();
    let mut protected = original.clone();
    protected.set_readonly(true);
    std::fs::set_permissions(&target, protected).expect("mark read-only");
    let result = incoming.receive(&target, || 0, |_| {}, |_| Ok(()));
    std::fs::set_permissions(&target, original).expect("restore fixture permissions");

    let Err(SessionError::Transfer(TransferError::Write { kind, .. })) = result else {
        panic!("expected a failed write");
    };
    assert_eq!(kind, ErrorKind::PermissionDenied);
    assert_eq!(std::fs::read_to_string(&target).expect("read back"), "keep");
    assert_eq!(
        classify(&sender.receive().expect("abort")),
        Some(Message::Abort)
    );
}

#[test]
fn success_is_not_visible_to_the_sender_inside_publication() {
    let root = temp_dir("publish-order");
    let (mut sender, incoming) = proposal(root.path());
    let target = root.path().join("staging");
    sender.set_read_timeout(Some(Duration::from_millis(20)));
    incoming
        .receive(
            &target,
            || 0,
            |_| {},
            |_| {
                read_progress(&mut sender);
                assert!(matches!(sender.receive(), Err(LinkError::TimedOut)));
                std::fs::rename(&target, root.path().join("saved"))
            },
        )
        .expect("publish");
    assert_eq!(
        classify(&sender.receive().expect("receipt")),
        Some(Message::Complete)
    );
}

#[test]
fn lost_confirmation_does_not_undo_publication() {
    let root = temp_dir("lost-reply");
    let (sender, incoming) = proposal(root.path());
    let target = root.path().join("staging");
    let saved = root.path().join("saved");
    incoming
        .receive(
            &target,
            || 0,
            |_| {},
            |_| {
                std::fs::rename(&target, &saved)?;
                drop(sender);
                Ok(())
            },
        )
        .expect("local publication survives a disconnected sender");
    assert!(saved.is_file());
}

#[test]
fn interactive_publication_reports_decline_before_any_success_receipt() {
    let root = temp_dir("decline");
    let (mut sender, mut incoming) = proposal(root.path());
    incoming.request.wait_for_approval = true;
    let result = incoming.receive(
        &root.path().join("staging"),
        || 0,
        |_| {},
        |waiting| {
            assert!(waiting());
            Err::<(), _>(ErrorKind::Interrupted.into())
        },
    );
    assert!(result.is_err());
    read_progress(&mut sender);
    read_progress(&mut sender);
    let reply = sender.receive().expect("abort");
    let raw = reply.payload.as_ref().expect("reason").get();
    let abort: TransferAbort = serde_json::from_str(raw).expect("abort");
    assert_eq!(abort.reason, TransferAbortReason::UserCancelled);
}

#[test]
fn a_disconnected_sender_is_visible_during_review() {
    let root = temp_dir("withdraw");
    let (sender, mut incoming) = proposal(root.path());
    incoming.request.wait_for_approval = true;
    let result = incoming.receive(
        &root.path().join("staging"),
        || 0,
        |_| {},
        |waiting| {
            drop(sender);
            assert!(!waiting());
            Err::<(), _>(ErrorKind::Interrupted.into())
        },
    );
    assert!(result.is_err());
}
