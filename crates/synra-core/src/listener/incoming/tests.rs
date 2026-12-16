use super::*;
use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::sync::mpsc;

fn bind() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback")
}

#[test]
fn drains_the_backlog_and_returns_blocking_connections() {
    let socket = bind();
    let addr = socket.local_addr().expect("address");
    let mut incoming = Incoming::from_listener(socket, &Cancellation::new()).expect("poller");
    let mut first = TcpStream::connect(addr).expect("first peer");
    let _second = TcpStream::connect(addr).expect("second peer");
    let mut accepted = incoming.accept(None).expect("accept").expect("first");
    let _next = incoming.accept(None).expect("accept").expect("second");
    assert!(
        incoming
            .accept(Some(Duration::from_millis(2)))
            .expect("idle")
            .is_none()
    );
    accepted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        first.write_all(b"hi").expect("send");
    });
    let mut bytes = [0; 2];
    accepted.read_exact(&mut bytes).expect("blocking read");
    assert_eq!(&bytes, b"hi");
    writer.join().expect("writer");
}

#[test]
fn cancellation_interrupts_all_pollers_and_survives_registration_races() {
    let cancel = Cancellation::new();
    let (done, receiver) = mpsc::channel();
    let mut readers = Vec::new();
    for _ in 0..2 {
        let mut incoming = Incoming::from_listener(bind(), &cancel).expect("poller");
        let done = done.clone();
        readers.push(std::thread::spawn(move || {
            assert!(incoming.accept(None).expect("cancelled").is_none());
            done.send(()).expect("signal");
        }));
    }
    std::thread::sleep(Duration::from_millis(20));
    cancel.cancel();
    for reader in readers {
        receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("woken");
        reader.join().expect("reader");
    }
    let mut late = Incoming::from_listener(bind(), &cancel).expect("late poller");
    assert!(late.accept(None).expect("already cancelled").is_none());
}

#[test]
#[ignore = "real loopback socket timing"]
fn accept_latency() {
    for event_driven in [false, true] {
        let socket = bind();
        let addr = socket.local_addr().expect("address");
        socket.set_nonblocking(true).expect("nonblocking");
        let mut incoming =
            Incoming::from_listener(socket.try_clone().expect("socket"), &Cancellation::new())
                .expect("poller");
        let (send, receive) = mpsc::sync_channel(0);
        let (go, wait) = mpsc::sync_channel(0);
        let client = std::thread::spawn(move || {
            for i in 0..20 {
                wait.recv().expect("listening");
                std::thread::sleep(Duration::from_micros(1000 + (i * 17500) % 50000));
                let start = Instant::now();
                let _connection = TcpStream::connect(addr).expect("connect");
                send.send(start).expect("report");
            }
        });
        let mut samples = Vec::new();
        for _ in 0..20 {
            go.send(()).expect("start");
            if event_driven {
                incoming
                    .accept(Some(Duration::from_secs(2)))
                    .expect("wait")
                    .expect("peer");
            } else {
                let start = Instant::now();
                while let Err(error) = socket.accept() {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    assert!(start.elapsed() < Duration::from_secs(2));
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            let end = Instant::now();
            samples.push(
                end.duration_since(receive.recv().expect("start"))
                    .as_micros(),
            );
        }
        client.join().expect("client");
        samples.sort_unstable();
        println!("event_driven={event_driven} us={samples:?}");
    }
}
