use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::host::Host;
use parking_lot::Mutex;

use super::messages;
use super::traffic::{TrafficCallbacks, TrafficContext};
use super::types::{no_cancel, no_kernel_events};
use super::{
    CancelCallback, FinishedCallback, InboundProgressEvent, KernelEventCallback, ProgressCallback,
    Served,
};

/// Receive one pairing request without enabling plugins or automatic transfers.
///
/// # Errors
/// Returns handshake or framing failures, including a blocked peer or
/// an event that requires services unavailable on this host.
pub fn handle_pairing(
    host: &crate::SharedHost,
    stream: std::net::TcpStream,
    data_dir: &Path,
    stop: &crate::supervisor::Cancellation,
) -> Result<super::PairingResult, String> {
    // This socket closes after one exchange. Registering a persistent
    // session here would retain a dead link for every rejected attempt.
    let mut link = accept_hello(
        host,
        stream,
        data_dir,
        synra_protocol::limits::HELLO_TIMEOUT,
        Some(stop),
    )?
    .into_link();
    let peer = link.peer();
    let envelope = link.receive().map_err(|error| error.to_string())?;
    if envelope.event.as_str() != synra_protocol::pairing::PAIR_REQUEST {
        return Err("expected a pairing request".into());
    }
    let desk = host.lock().pairing();
    Ok(super::pairing::answer_pairing(
        &mut link, &desk, &envelope, data_dir, &peer,
    ))
}

// Never hold the host lock across network or database I/O. A successful
// Hello only identifies the claimed peer. It does not grant consent.
fn accept_hello(
    host: &crate::SharedHost,
    stream: std::net::TcpStream,
    data_dir: &Path,
    timeout: Duration,
    stop: Option<&crate::supervisor::Cancellation>,
) -> Result<crate::host::Dialled, String> {
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let now = crate::reading_millis(synra_store::sqlite::now_ms());
    let (configuration, mut flags) = host.lock().dialling_parts();
    flags.timeout = Some(timeout.min(flags.timeout.unwrap_or(timeout)));
    let handshake = if let Some(stop) = stop {
        let peer = stream.peer_addr().map_err(|e| e.to_string())?;
        let stream =
            super::interruptible::Interruptible::new(stream, stop).map_err(|e| e.to_string())?;
        configuration.accept_io(stream, peer, flags, now)
    } else {
        configuration.accept_stream(stream, flags, now)
    }
    .and_then(|accepted| {
        let peer = accepted.negotiated().device_id.to_string();
        let blocked = synra_store::SynraDb::open(&data_dir.join(synra_store::DB_FILE_NAME))
            .and_then(|db| db.paired_device(&peer))
            .map_err(|error| crate::HostError::Authentication {
                why: error.to_string(),
            })?
            .is_some_and(|row| row.blocked);
        if blocked {
            return Err(crate::HostError::Authentication {
                why: "this peer is blocked".to_owned(),
            });
        }
        Ok(accepted)
    });
    handshake.map_err(|error| {
        host.lock().count_link_closed("handshake");
        error.to_string()
    })
}

/// Authenticates an approved peer and reads business traffic with per-frame authorization checks.
///
/// The host must have persistent credentials configured. This wrapper chooses default transfer
/// callbacks; neither an unknown peer nor a legacy token can bypass the authenticated entry.
#[must_use]
pub fn handle(
    host: &Arc<Mutex<Host>>,
    stream: std::net::TcpStream,
    data_dir: &Path,
    router: &Arc<crate::dispatch::orchestrate::Router>,
    on_finished: &FinishedCallback,
) -> Served {
    let on_progress: Arc<ProgressCallback> = Arc::new(|_event: &InboundProgressEvent| {});
    let offer: Arc<crate::inbound::OfferCallback> = Arc::new(crate::inbound::auto_accept);
    handle_with(
        host,
        stream,
        data_dir,
        router,
        on_finished,
        &on_progress,
        &offer,
        &no_cancel(),
        &no_kernel_events(),
    )
}

/// Handles one connection, reporting each step of an inbound transfer.
// The nine are the connection, where it writes, the shared pairing desk, the router, the two observers, and the question a
// host is asked about the transfer. The wrappers below hide most of them.
#[allow(clippy::too_many_arguments)]
pub fn handle_with(
    host: &Arc<Mutex<Host>>,
    stream: std::net::TcpStream,
    data_dir: &Path,
    router: &Arc<crate::dispatch::orchestrate::Router>,
    on_finished: &FinishedCallback,
    on_progress: &Arc<ProgressCallback>,
    offer: &Arc<crate::inbound::OfferCallback>,
    should_cancel: &Arc<CancelCallback>,
    on_kernel_events: &Arc<KernelEventCallback>,
) -> Served {
    handle_within_with(
        host,
        stream,
        data_dir,
        synra_protocol::limits::HELLO_TIMEOUT,
        router,
        on_finished,
        on_progress,
        offer,
        should_cancel,
        on_kernel_events,
    )
}

/// Handshakes on a connection with a chosen deadline for the exchange.
///
/// # Why the deadline is set here rather than left to `Flags`
///
/// Because `Flags` governs the *dialling* side, and a listener has no flags of its own — an inbound connection is not
/// something this kernel initiated, so there is no caller to have chosen them. Without a deadline the reading half blocks
/// for ever, and a peer that connects and then says nothing holds a thread and a socket until the process ends. The
/// protocol's own handshake timeout is the right figure: it is how long every other part of the kernel believes a `Hello`
/// may take.
#[must_use]
pub fn handle_within(
    host: &Arc<Mutex<Host>>,
    stream: std::net::TcpStream,
    data_dir: &Path,
    timeout: Duration,
    router: &Arc<crate::dispatch::orchestrate::Router>,
    on_finished: &FinishedCallback,
) -> Served {
    let on_progress: Arc<ProgressCallback> = Arc::new(|_event: &InboundProgressEvent| {});
    let offer: Arc<crate::inbound::OfferCallback> = Arc::new(crate::inbound::auto_accept);
    handle_within_with(
        host,
        stream,
        data_dir,
        timeout,
        router,
        on_finished,
        &on_progress,
        &offer,
        &no_cancel(),
        &no_kernel_events(),
    )
}

/// Handles one connection, reporting each step of an inbound transfer, with a chosen handshake deadline.
// The eight are the connection, where it writes, its deadline, the shared pairing desk, the router, and the two
// observers. A struct would rename them without making the call site shorter, and the two `handle` wrappers that hide
// most of them exist precisely because most callers need neither observer.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn handle_within_with(
    host: &Arc<Mutex<Host>>,
    stream: std::net::TcpStream,
    data_dir: &Path,
    timeout: Duration,
    router: &Arc<crate::dispatch::orchestrate::Router>,
    on_finished: &FinishedCallback,
    on_progress: &Arc<ProgressCallback>,
    offer: &Arc<crate::inbound::OfferCallback>,
    should_cancel: &Arc<CancelCallback>,
    on_kernel_events: &Arc<KernelEventCallback>,
) -> Served {
    // ★ Read before the handshake consumes the stream, and kept as text. It is the one fact about the requester this side
    // *observed* rather than was told: a prompt shows the name the device chose, and the address is what lets a user
    // recognise a machine they have never paired with. A socket that cannot report it yields an empty string, because a
    // prompt without an address is still a prompt and refusing to show one would be worse.
    let peer_address = stream
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_default();
    let established = accept_hello(host, stream, data_dir, timeout, None).and_then(|accepted| {
        let now = crate::reading_millis(synra_store::sqlite::now_ms());
        host.lock()
            .adopt(accepted, now)
            .map_err(|error| error.to_string())
    });
    let link = match established {
        Ok(link) => link,
        Err(error) => {
            return Served {
                peer: None,
                events: Vec::new(),
                finished: Vec::new(),
                ended: Some(error),
            };
        }
    };

    // ★ The shared desk, not a per-connection state. A prompt raised on this connection is answered by a user who is not
    // on it at all, and a per-connection state would make that answer invisible here — the dialer would wait out its own
    // thirty-second window for a decision the user had already made.
    // ★ 配对的那张桌子：随连接线程带进来，但它属于整套 Host——另一个连接上的人也会改它。
    let desk = host.lock().pairing();

    messages::run_loop(
        link,
        &peer_address,
        &TrafficContext {
            host,
            data_dir,
            router,
            timeout,
            desk: &desk,
        },
        &TrafficCallbacks {
            on_finished,
            on_progress,
            offer,
            should_cancel,
            on_kernel_events,
        },
    )
}
