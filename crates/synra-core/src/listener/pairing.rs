use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::link::{LinkError, PeerLink};
use synra_protocol::envelope::Envelope;

/// Outcome of a single incoming exchange. Only a successful local write
/// establishes the relationship on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingResult {
    /// Nothing was approved, including malformed, stale or cancelled attempts.
    NotPaired,
    /// A new relationship was written to this profile.
    Paired,
    /// The user explicitly confirmed a new channel for this known device.
    Repaired(synra_protocol::DeviceId),
    /// The previous channel authenticated its own removal.
    Unpaired(synra_protocol::DeviceId),
    /// The user accepted but the peer disconnected before the reply.
    ReplyFailed,
    /// A newer relationship won the race or the database refused the write.
    StoreFailed,
}

/// 回应一次配对请求：把码摆到桌上，等一个人回答，然后回复对方。
///
/// # 为什么这里可以阻塞
///
/// 因为配对的全部内容就是「等一个人」：它不像插件列表那样有一个立刻可得的事实。每连接一个线程，
/// 所以停在这里不挡 accept 循环；而两分钟的上限保证它不会永远停下去。
pub(super) fn answer_pairing(
    link: &mut PeerLink,
    desk: &Arc<crate::pairing::Service>,
    envelope: &Envelope,
    data_dir: &Path,
    peer: &synra_protocol::ids::DeviceId,
) -> PairingResult {
    if envelope.target != link.local() || envelope.reply_to.is_some() || envelope.from != *peer {
        return PairingResult::NotPaired;
    }
    let Some(request) = envelope.payload.as_ref().and_then(|raw| {
        serde_json::from_str::<synra_protocol::pairing::PairRequest>(raw.get()).ok()
    }) else {
        return PairingResult::NotPaired;
    };
    if request.from != *peer {
        send_pair_answer(link, peer, false);
        return PairingResult::NotPaired;
    }
    if request.code().is_err() {
        send_pair_answer(link, peer, false);
        return PairingResult::NotPaired;
    };
    let Ok(db) = synra_store::SynraDb::open(&data_dir.join(synra_store::DB_FILE_NAME)) else {
        return PairingResult::StoreFailed;
    };
    let id = peer.to_string();
    let previous = match db.paired_device(&id) {
        Ok(None) => None,
        Ok(Some(row)) if !row.blocked => {
            let Ok(Some(keys)) = db.channel_keys(&id) else {
                return PairingResult::NotPaired;
            };
            Some((row.paired_at_ms, keys))
        }
        _ => {
            send_pair_answer(link, peer, false);
            return PairingResult::NotPaired;
        }
    };
    let Ok(name) = crate::identity::check_display_name(&request.display_name) else {
        send_pair_answer(link, peer, false);
        return PairingResult::NotPaired;
    };
    let Some((code, keys)) =
        link.enroll(false, envelope.payload_str().unwrap_or_default().as_bytes())
    else {
        return PairingResult::NotPaired;
    };
    let Ok(ask) = desk.receive_verified(
        code,
        request.from,
        name,
        request.platform,
        previous.as_ref().map(|p| p.0),
    ) else {
        send_pair_answer(link, peer, false);
        return PairingResult::NotPaired;
    };
    link.set_read_timeout(Some(Duration::from_millis(50)));
    let accepted = loop {
        match link.receive() {
            Err(LinkError::TimedOut) => {}
            Ok(answer) => {
                // Only a withdrawal is legal while we wait. Close on any other
                // frame as well so a second request cannot inherit consent.
                if answer.event.as_str() != synra_protocol::pairing::PAIR_CANCEL
                    || answer.reply_to.is_some()
                    || answer.payload.is_some()
                {
                    eprintln!("synra: unexpected frame during pairing");
                }
                let _ = desk.withdraw_ask(ask.id);
                return PairingResult::NotPaired;
            }
            Err(_) => {
                let _ = desk.withdraw_ask(ask.id);
                return PairingResult::NotPaired;
            }
        }
        if let Some(decision) = desk.decision_for(ask.id) {
            break decision == crate::pairing::Decision::Accepted;
        }
    };
    // ★ 只有答复真的发出去了才写记录：发不出去意味着对方已经撤回，写下的会是一行单方面记录。
    let sent = send_pair_answer(link, peer, accepted);
    if !accepted {
        return PairingResult::NotPaired;
    }
    if !sent {
        return PairingResult::ReplyFailed;
    }
    let record = crate::pairing_record::record(
        *peer,
        &ask.peer_name,
        request.platform,
        None,
        synra_store::sqlite::now_ms(),
    );
    let outcome = if let Some((_, old)) = previous {
        if !db
            .replace_channel_pair(&record, &old, &keys)
            .unwrap_or(false)
        {
            return PairingResult::StoreFailed;
        }
        PairingResult::Repaired(*peer)
    } else {
        if !db
            .insert_channel_pair(&record, Some(&keys))
            .unwrap_or(false)
        {
            return PairingResult::StoreFailed;
        }
        PairingResult::Paired
    };
    desk.recorded();
    outcome
}

/// 一条配对连接只回答一次。发送失败时接收方不能写入配对记录。
fn send_pair_answer(
    link: &mut PeerLink,
    peer: &synra_protocol::ids::DeviceId,
    accepted: bool,
) -> bool {
    let response = synra_protocol::pairing::PairResponse { accepted };
    // ★ 答复由**本机**发出，回到问的那台设备：`link.local()` 是本机，`peer` 是对端。
    // 把请求里的 `from` 当发送者会写出一条"发问者发给自己"的信封。
    match crate::messaging::pair_response(
        link.local(),
        *peer,
        response,
        synra_protocol::ids::TraceId::new(),
        synra_store::sqlite::now_ms(),
    ) {
        Ok(answer) => {
            if let Err(error) = link.send(&answer) {
                eprintln!("synra-daemon: the pairing answer could not be sent to {peer}: {error}");
            } else {
                return true;
            }
        }
        Err(error) => eprintln!("synra-daemon: the pairing answer could not be built: {error}"),
    }
    false
}
