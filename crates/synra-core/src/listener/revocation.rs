//! Revoke a single pairing even when the other endpoint is currently offline.
//! Noise K lets the sender seal the notice once, before erasing its private key.
//! Only a peer with the corresponding channel can return the enclosed receipt.
use std::{net::SocketAddr, path::Path, time::Duration};

use synra_protocol::{
    DeviceId, RequestId, TraceId,
    envelope::{Envelope, OutboundSpec},
    event::EventName,
};
use synra_store::{SynraDb, sqlite::now_ms};

use super::PairingResult;
use crate::{PeerLink, SharedHost};

pub(super) const EVENT: &str = "_synra.pair.revoke";
const ACK: &str = "_synra.pair.revoked";
const LIMIT: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(2);

fn channel(
    keys: &[u8; 64],
    from: DeviceId,
    to: DeviceId,
    sender: bool,
) -> Option<snow::HandshakeState> {
    let (private, public) = keys.split_at(32);
    let purpose = format!("synra/1/{from}/{to}/{EVENT}");
    let builder = snow::Builder::new("Noise_K_25519_ChaChaPoly_SHA256".parse().ok()?)
        .local_private_key(private)
        .ok()?
        .remote_public_key(public)
        .ok()?
        .prologue(purpose.as_bytes())
        .ok()?;
    if sender {
        builder.build_initiator().ok()
    } else {
        builder.build_responder().ok()
    }
}

fn seal(keys: &[u8; 64], from: DeviceId, to: DeviceId, receipt: &str) -> Option<Vec<u8>> {
    let mut packet = vec![0; LIMIT];
    let size = channel(keys, from, to, true)?
        .write_message(receipt.as_bytes(), &mut packet)
        .ok()?;
    packet.truncate(size);
    Some(packet)
}

fn open(keys: &[u8; 64], from: DeviceId, to: DeviceId, packet: &[u8]) -> Option<RequestId> {
    let mut plain = [0; LIMIT];
    let size = channel(keys, from, to, false)?
        .read_message(packet, &mut plain)
        .ok()?;
    std::str::from_utf8(plain.get(..size)?).ok()?.parse().ok()
}

/// Remove the current channel and durably queue its authenticated notification.
/// Returns false if no such channel remains or the notice could not be sealed.
///
/// # Errors
/// Returns a storage error if reading or removing the channel fails.
pub fn enqueue(
    db: &SynraDb,
    local: DeviceId,
    peer: DeviceId,
    keys: &[u8; 64],
) -> Result<bool, synra_store::DbError> {
    let receipt = RequestId::new().to_string();
    let Some(packet) = seal(keys, local, peer, &receipt) else {
        return Ok(false);
    };
    db.revoke_channel(&peer.to_string(), keys, Some((&receipt, &packet)))
}

fn send<T: serde::Serialize>(link: &mut PeerLink, event: &str, payload: &T) -> Option<()> {
    let spec = OutboundSpec {
        event: EventName::parse(event).ok()?,
        from: link.local(),
        target: link.peer(),
        trace_id: TraceId::new(),
        sent_at_ms: now_ms(),
        ttl_ms: None,
    };
    let envelope = Envelope::outbound(spec, Some(payload)).ok()?;
    link.set_write_timeout(Some(TIMEOUT));
    link.send(&envelope).ok()
}

/// Deliver a queued packet without holding a database or host lock.
/// Only an acknowledgement for this exact packet completes delivery.
#[must_use]
pub fn deliver(
    host: &SharedHost,
    address: SocketAddr,
    peer: DeviceId,
    receipt: &str,
    packet: &[u8],
) -> bool {
    let (config, mut flags) = host.lock().dialling_parts();
    flags.timeout = Some(TIMEOUT);
    let Ok(connection) = crate::host::dial_peer(
        &config,
        flags,
        address,
        peer,
        crate::reading_millis(now_ms()),
    ) else {
        return false;
    };
    let mut link = connection.into_link();
    link.set_read_timeout(Some(TIMEOUT));
    if send(&mut link, EVENT, &packet).is_none() {
        return false;
    }
    let Ok(answer) = link.receive() else {
        return false;
    };
    answer.event.as_str() == ACK
        && answer.from == peer
        && answer.target == link.local()
        && answer.reply_to.is_none()
        && answer
            .payload_str()
            .and_then(|raw| serde_json::from_str::<String>(raw).ok())
            .as_deref()
            == Some(receipt)
}

fn verify(link: &PeerLink, envelope: &Envelope, db: &SynraDb) -> Option<RequestId> {
    if envelope.target != link.local()
        || envelope.from != link.peer()
        || envelope.reply_to.is_some()
    {
        return None;
    }
    let raw = envelope.payload_str()?;
    if raw.len() > LIMIT * 4 + 1 {
        return None;
    }
    let packet: Vec<u8> = serde_json::from_str(raw).ok()?;
    if packet.len() > LIMIT {
        return None;
    }
    let id = link.peer().to_string();
    let keys = db.channel_keys(&id).ok()??;
    let receipt = open(&keys, link.peer(), link.local(), &packet)?;
    db.revoke_channel(&id, &keys, None).ok()?.then_some(receipt)
}

pub(super) fn receive(link: &mut PeerLink, envelope: &Envelope, data_dir: &Path) -> PairingResult {
    let Ok(db) = SynraDb::open(&data_dir.join(synra_store::DB_FILE_NAME)) else {
        return PairingResult::StoreFailed;
    };
    let Some(receipt) = verify(link, envelope, &db) else {
        return PairingResult::NotPaired;
    };
    let _ = send(link, ACK, &receipt.to_string());
    PairingResult::Unpaired(link.peer())
}
