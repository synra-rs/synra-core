use super::super::{Host, HostError};
use super::{A, B, device, host, listening, network_now};
use crate::link::PeerLink;
use crate::peer::Flags;
use synra_protocol::discovery::DeviceAnnouncement;
use synra_protocol::handshake::PROTOCOL_VERSION;
use synra_protocol::ids::DeviceId;
use synra_protocol::session::PlatformKind;

fn accept_bounded(mut server: Host) -> (Host, PeerLink) {
    server.listen_nonblocking().expect("nonblocking listener");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let stream = loop {
        if let Some(stream) = server.try_accept().expect("accept poll") {
            break stream;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no connection before deadline"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let (parts, _) = server.dialling_parts();
    let dialled = parts
        .accept_stream(stream, Flags::production(), network_now())
        .expect("Hello");
    let link = server.adopt(dialled, network_now()).expect("session");
    (server, link)
}

#[test]
fn accepting_a_connection_preserves_the_announced_listening_port() {
    let (mut server, _server_db, address) = listening(A, "Laptop");
    let (mut client, _client_db, client_address) = listening(B, "Phone");
    client.set_flags(Flags::production());
    server.heard(
        &DeviceAnnouncement {
            device_id: device(B),
            display_name: "Phone".to_owned(),
            protocol: PROTOCOL_VERSION,
            port: client_address.port(),
            platform: Some(PlatformKind::Android),
            app_version: None,
            features: Vec::new(),
        },
        client_address,
        1_000,
    );
    let serving = std::thread::spawn(move || accept_bounded(server));
    let link = client.dial(address, device(A), network_now());
    let (server, _server_link) = serving.join().expect("finished");
    let link = link.expect("dials");
    assert_eq!(server.address_of(device(B)), Some(client_address));
    assert_eq!(
        client.address_of(device(A)),
        Some(address),
        "an outgoing dial records the listening endpoint"
    );
    drop(link);
}

#[test]
fn an_unexpected_hello_id_cannot_create_a_session() {
    let (server, _server_db, address) = listening(A, "Laptop");
    let (mut client, _client_db) = host(B, "Phone");
    client.set_flags(Flags::production());
    let serving = std::thread::spawn(move || accept_bounded(server));
    let expected = DeviceId::new();
    let result = client.dial(address, expected, network_now());
    serving.join().expect("finished");
    assert_eq!(
        result.unwrap_err(),
        HostError::UnexpectedPeer {
            expected,
            announced: device(A)
        }
    );
    assert!(client.sessions().is_empty());
}

#[test]
fn a_handshake_cannot_be_adopted_by_a_different_local_identity() {
    let (server, _server_db, address) = listening(A, "Laptop");
    let (client, _client_db) = host(B, "Phone");
    let (parts, _) = client.dialling_parts();
    let serving = std::thread::spawn(move || accept_bounded(server));
    let dialled = crate::host::dial_peer(
        &parts,
        Flags::production(),
        address,
        device(A),
        network_now(),
    )
    .expect("client Hello");
    let (mut other, _other_db) = host(&DeviceId::new().to_string(), "Tablet");
    serving.join().expect("finished");
    assert_eq!(
        other.adopt(dialled, network_now()).unwrap_err(),
        HostError::WrongHost
    );
    assert!(other.sessions().is_empty());
    assert!(other.address_of(device(A)).is_none());
}
