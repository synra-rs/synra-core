//! Verify the pairing initiator against a real peer and an isolated store.

use super::{A, B, accept_bounded, accept_stream, device, host, listening, network_now};
use crate::pairing_dial::{DialError, Finished, dial};
use crate::peer::Flags;
use synra_protocol::envelope::Envelope;
use synra_protocol::ids::{RequestId, TraceId};
use synra_protocol::pairing::{PAIR_REQUEST, PairResponse};
use synra_protocol::session::PlatformKind;

fn exchange(edit: fn(&mut Envelope)) -> Result<Finished, DialError> {
    let (server, _server_db, address) = listening(A, "Laptop");
    let (mut client, db) = host(B, "Phone");
    client.set_flags(Flags::production());
    let desk = client.pairing();
    let offer = desk
        .begin(device(A), "Laptop", PlatformKind::Desktop, false)
        .expect("offer");
    let serving = std::thread::spawn(move || {
        let (_server, mut link) = accept_bounded(server);
        link.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let request = link.receive().expect("one question");
        assert_eq!(request.event.as_str(), PAIR_REQUEST);
        assert!(request.reply_to.is_none());
        link.enroll(false, request.payload_str().expect("payload").as_bytes())
            .expect("paired channel");
        let mut response = crate::messaging::pair_response(
            link.local(),
            link.peer(),
            PairResponse::accept(),
            TraceId::new(),
            synra_store::sqlite::now_ms(),
        )
        .expect("response");
        edit(&mut response);
        link.send(&response).expect("wire response");
    });
    let result = dial(&crate::shared(client), address, &offer, db.root());
    serving.join().expect("finished");
    assert!(desk.pending().is_none());
    let paired = db.paired_device(A).expect("read pair record");
    assert_eq!(paired.is_some(), matches!(result, Ok(Finished::Paired)));
    result
}

#[test]
fn an_invalid_request_cannot_open_a_confirmation() {
    use crate::listener::{IncomingRequest, PairingResult, receive_request};
    use crate::supervisor::Cancellation;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use synra_protocol::pairing::{PairCode, PairRequest};

    let (mut server, db, address) = listening(A, "Laptop");
    let (mut client, _client_db) = host(B, "Phone");
    client.set_flags(Flags::production());
    let changed = Arc::new(AtomicBool::new(false));
    let notified = changed.clone();
    server
        .pairing()
        .set_sink(Arc::new(move || notified.store(true, Ordering::SeqCst)));
    let serving = std::thread::spawn(move || {
        let stream = accept_stream(&mut server);
        let host = crate::shared(server);
        let result = receive_request(&host, stream, db.root(), &Cancellation::new());
        assert!(matches!(
            result,
            Ok(IncomingRequest::Pairing(PairingResult::NotPaired))
        ));
        assert!(db.paired_device(B).unwrap().is_none());
    });
    let mut link = client
        .dial(address, device(A), network_now())
        .expect("Hello");
    let request = PairRequest::new(
        PairCode::generate(),
        device(B),
        "Phone",
        PlatformKind::Android,
    );
    let mut envelope = crate::messaging::pair_request(
        device(B),
        device(A),
        &request,
        TraceId::new(),
        synra_store::sqlite::now_ms(),
    )
    .unwrap();
    envelope.reply_to = Some(RequestId::new());
    link.send(&envelope).expect("request");
    drop(link);
    serving.join().expect("listener finished");
    assert!(
        !changed.load(Ordering::SeqCst),
        "no prompt, even transiently"
    );
}

#[test]
fn approval_records_the_responding_peer() {
    assert!(matches!(exchange(|_| {}), Ok(Finished::Paired)));
}

#[test]
fn a_negative_decision_is_a_refusal() {
    let result = exchange(|message| {
        message.payload = Some(serde_json::value::to_raw_value(&PairResponse::refuse()).unwrap());
    });
    assert!(matches!(result, Ok(Finished::Refused)));
}

#[test]
fn a_missing_decision_is_a_protocol_error() {
    assert!(matches!(
        exchange(|message| message.payload = None),
        Err(DialError::InvalidResponse)
    ));
}

#[test]
fn a_reversed_withdrawal_is_not_a_response() {
    let result = exchange(|message| {
        *message = crate::messaging::pair_cancel(
            message.from,
            message.target,
            TraceId::new(),
            synra_store::sqlite::now_ms(),
        )
        .expect("withdrawal");
    });
    assert!(matches!(result, Err(DialError::InvalidResponse)));
}

#[test]
fn a_correlated_reply_cannot_approve_a_single_exchange() {
    let result = exchange(|message| message.reply_to = Some(RequestId::new()));
    assert!(matches!(result, Err(DialError::InvalidResponse)));
}
