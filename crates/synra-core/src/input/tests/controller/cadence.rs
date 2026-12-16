use super::{Command, Duration, Effect, json, with_session};
use std::time::Instant;

#[test]
fn page_receives_the_sample_id_once_after_the_execution_ack() {
    with_session(Duration::ZERO, |request, session, events, _| {
        let started = Instant::now();
        let mut snapshot = request(json!({
            "op":"frame", "session":session, "commands":[Command::LeftClick], "sampleId":17
        }));
        assert_eq!(
            events.recv_timeout(Duration::from_secs(2)).unwrap().0,
            Effect::Apply(Command::LeftClick)
        );
        let status = || request(json!({"op":"status", "session":session}));
        while snapshot.get("receipts").is_none() {
            assert!(started.elapsed() < Duration::from_secs(2));
            std::thread::yield_now();
            snapshot = status();
        }
        let records = snapshot["receipts"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["first"], 17);
        assert_eq!(records[0]["last"], 17);
        assert_eq!(records[0]["kind"], "click");
        let age = Duration::from_micros(records[0]["ageUs"].as_u64().unwrap());
        assert!(age <= started.elapsed());
        assert!(status().get("receipts").is_none());
        request(json!({"op":"close", "session":session}));
    });
}

/// Run explicitly with --ignored --nocapture. Report observed intervals, never gate on OS timing.
#[test]
#[ignore = "real TCP input cadence measurement"]
fn input_cadence_over_loopback() {
    for delay_ms in [0, 8, 20] {
        with_session(
            Duration::from_millis(delay_ms),
            |request, session, events, _| {
                let mut previous = None;
                let mut intervals = Vec::new();
                // The next sample arrives while the previous packet is still being acknowledged.
                for index in 0..=120 {
                    let command = Command::Move {
                        dx: f64::from(index + 1),
                        dy: 1.0,
                    };
                    request(json!({"op":"frame","session":session,"commands":[command]}));
                    let (effect, now) = events.recv_timeout(Duration::from_secs(2)).unwrap();
                    assert_eq!(effect, Effect::Apply(command));
                    if let Some(last) = previous.replace(now) {
                        intervals.push(now.duration_since(last));
                    }
                }
                request(json!({"op":"close","session":session}));
                intervals.sort_unstable();
                let total = intervals.iter().sum::<Duration>();
                println!(
                    "receiver delay {delay_ms} ms, 120 intervals, {:.2} Hz, p50 {:?}, p95 {:?}",
                    120.0 / total.as_secs_f64(),
                    intervals[59],
                    intervals[113]
                );
            },
        );
    }
}
