use super::{Command, Duration, Effect, json, with_session};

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
