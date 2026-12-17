use super::*;
use synra_protocol::{RequestId, TraceId, event::EventName};

fn request() -> Envelope {
    Envelope::outbound(
        OutboundSpec {
            event: EventName::parse("_plugin.@acme/notes.ready").unwrap(),
            target: DeviceId::new(),
            from: DeviceId::new(),
            trace_id: TraceId::new(),
            sent_at_ms: 100,
            ttl_ms: Some(1000),
        },
        Some(&serde_json::json!({"value":42})),
    )
    .unwrap()
}

fn reply(request: &Envelope, result: &RemoteAdmission) -> Envelope {
    Envelope::reply_to(
        request,
        EventName::parse(REMOTE_RECEIPT_EVENT).unwrap(),
        request.target,
        101,
        Some(result),
    )
    .unwrap()
}

#[test]
fn admission_accepts_only_the_exact_peer_request_and_trace() {
    let request = request();
    let valid = reply(&request, &RemoteAdmission::Accepted);
    receipt(&request, &valid).unwrap();
    for field in 0..5 {
        let mut other = valid.clone();
        match field {
            0 => other.from = DeviceId::new(),
            1 => other.target = DeviceId::new(),
            2 => other.trace_id = TraceId::new(),
            3 => other.reply_to = Some(RequestId::new()),
            _ => other.event.clone_from(&request.event),
        }
        assert_eq!(
            receipt(&request, &other).unwrap_err().code,
            ErrorCode::ProtocolViolation
        );
    }
}

#[test]
fn peer_refusals_and_exhausted_deadlines_cannot_count_as_admission() {
    let request = request();
    let refused = reply(
        &request,
        &RemoteAdmission::Refused {
            error: SynraError::new(ErrorCode::RateLimited, "full"),
        },
    );
    assert_eq!(
        receipt(&request, &refused).unwrap_err().code,
        ErrorCode::RateLimited
    );
    assert_eq!(
        remaining(Instant::now()).unwrap_err().code,
        ErrorCode::Timeout
    );
}
