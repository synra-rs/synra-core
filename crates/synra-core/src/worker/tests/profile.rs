//! Loopback only. Separate lock-hold measurements from worker scheduling.
use super::{A, B, host, service};
use std::time::{Duration, Instant};

#[test]
#[ignore = "manual comparison of UDP worker ticks"]
fn profile_discovery_ticks() {
    let mut durations = Vec::new();
    for _ in 0..20 {
        let mut client = service(A, Duration::from_secs(60));
        let mut responder = service(B, Duration::from_secs(60));
        let mut laptop = host(A, "Laptop");
        let mut phone = host(B, "Phone");
        client.next_query = Instant::now() + Duration::from_secs(60);
        responder.next_query = client.next_query;
        let start = Instant::now();
        let idle = client.tick(&mut laptop, 1_000, start, 0);
        let held = start.elapsed();
        assert!(!idle.broadcast && idle.errors.is_empty());
        let address = responder.responder_address().expect("responder");
        let start = Instant::now();
        client
            .querier
            .send_query(&client.ours, address)
            .expect("query");
        let query = responder.tick(&mut phone, 1_001, Instant::now(), 0);
        assert_eq!(query.askers.len(), 1);
        responder
            .answer(*query.askers.first().expect("sender"))
            .expect("response");
        let answer = client.tick(&mut laptop, 1_002, Instant::now(), 0);
        let received = start.elapsed();
        assert_eq!(answer.absorbed.len(), 1);
        assert!(laptop.discovery().get(client.ours.device_id).is_none());
        assert!(laptop.discovery().get(responder.ours.device_id).is_some());
        durations.push([held.as_nanos(), received.as_nanos()]);
    }
    for (index, label) in ["idle tick", "query to fresh candidate"].iter().enumerate() {
        durations.sort_unstable_by_key(|row| row[index]);
        let quantiles = [9, 18, 19].map(|rank| durations[rank][index]);
        println!("{label} n=20 ns p50/p95/max={quantiles:?}");
    }
}

#[test]
#[ignore = "manual loopback measurement including both independent worker waits"]
fn profile_discovery_workers() {
    use crate::supervisor::Cancellation;
    use parking_lot::Mutex;
    use std::sync::{Arc, atomic::AtomicI64, mpsc};

    let mut samples = Vec::new();
    for round in 0..20 {
        let mut client = service(A, Duration::from_secs(60));
        let mut responder = service(B, Duration::from_secs(60));
        client.next_query = Instant::now() + Duration::from_secs(60);
        responder.next_query = client.next_query;
        let address = responder.responder_address().expect("responder");
        let peer = responder.ours.device_id;
        let cancel = Cancellation::new();
        let (tx, rx) = mpsc::channel();
        let client = Arc::new(Mutex::new(client));
        let start_worker = |service, id, name| {
            let cancel = cancel.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                super::super::run_recording(
                    &service,
                    &Arc::new(Mutex::new(host(id, name))),
                    &Arc::new(AtomicI64::new(0)),
                    &cancel,
                    synra_store::sqlite::now_ms,
                    move |peers| {
                        if peers.iter().any(|candidate| candidate.device_id == peer) {
                            let _ = tx.send(Instant::now());
                        }
                    },
                );
            })
        };
        let laptop = start_worker(Arc::clone(&client), A, "Laptop");
        let phone = start_worker(Arc::new(Mutex::new(responder)), B, "Phone");
        // Spread starts over one 200 ms polling interval. No broadcast outside loopback.
        std::thread::sleep(Duration::from_millis(10 * round));
        let start = Instant::now();
        let sent = {
            let guard = client.lock();
            guard.querier.send_query(&guard.ours, address)
        };
        let received = rx.recv_timeout(Duration::from_secs(2));
        cancel.cancel();
        laptop.join().expect("client stopped");
        phone.join().expect("responder stopped");
        sent.expect("query sent");
        samples.push(
            received
                .expect("fresh peer")
                .duration_since(start)
                .as_micros(),
        );
    }
    samples.sort_unstable();
    let quantiles = [9, 18, 19].map(|rank| samples[rank]);
    println!("query to worker callback n=20 us p50/p95/max={quantiles:?}");
}
