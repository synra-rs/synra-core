use super::super::SUBSCRIBER_QUEUE_CAPACITY;
use super::{Tick, bus};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn timeout_leaves_the_subscription_usable_and_ready_data_beats_the_deadline() {
    let bus = bus();
    let id = bus.subscribe();
    let deadline = Instant::now() + Duration::from_millis(10);
    assert_eq!(
        bus.take_until(id, deadline).unwrap_err(),
        mpsc::RecvTimeoutError::Timeout
    );
    assert!(Instant::now() >= deadline);
    for _ in 0..=SUBSCRIBER_QUEUE_CAPACITY {
        bus.emit(Tick(1));
    }
    let batch = bus.take_until(id, deadline).expect("already queued");
    assert_eq!(batch.first_seq(), 2);
    assert_eq!(batch.missed(), 1);
    assert!(bus.take(id).is_none());
}

#[test]
fn publication_wakes_each_reader_and_removal_releases_its_reader() {
    let bus = bus();
    let removed = bus.subscribe();
    let ids = [removed, bus.subscribe(), bus.subscribe()];
    std::thread::scope(|scope| {
        let (started, ready) = mpsc::channel();
        let (finished, results) = mpsc::channel();
        let deadline = Instant::now() + Duration::from_secs(5);
        for id in ids {
            let (started, finished, bus) = (started.clone(), finished.clone(), &bus);
            scope.spawn(move || {
                started.send(()).unwrap();
                let batch = bus.take_until(id, deadline);
                finished.send((id, batch)).unwrap();
            });
        }
        for _ in ids {
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
        }
        assert!(bus.unsubscribe(removed));
        let (id, batch) = results.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(id, removed);
        assert_eq!(batch.unwrap_err(), mpsc::RecvTimeoutError::Disconnected);
        bus.emit(Tick(42));
        for _ in 0..2 {
            let (_, batch) = results.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(batch.unwrap().events(), &[Tick(42)]);
        }
    });
}

#[test]
fn concurrent_emitters_publish_in_the_order_of_their_returned_numbers() {
    let bus = bus();
    let id = bus.subscribe();
    let mut published = std::thread::scope(|scope| {
        let workers = (0..4)
            .map(|worker| {
                let bus = &bus;
                scope.spawn(move || {
                    (0..SUBSCRIBER_QUEUE_CAPACITY / 4)
                        .map(|_| (bus.emit(Tick(worker)), Tick(worker)))
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    published.sort_unstable_by_key(|(seq, _)| *seq);
    let batch = bus.take(id).unwrap();
    assert_eq!(batch.first_seq(), 1);
    assert!(
        batch
            .events()
            .iter()
            .eq(published.iter().map(|(_, value)| value))
    );
}
