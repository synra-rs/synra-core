//! 发起侧：拨过去，把码给对方看，等一个答复。
//!
//! # 为什么这不像接收侧那样「挂着等」
//!
//! 接收侧等的是**本机的人**，桌子变了就能醒；发起侧等的是**对面的人**，答复从 socket 来。
//! 所以这里是一个读取循环：每读到一条消息就看它是不是答复，每读不到就回头看桌子是不是已经被本机取消。
//!
//! # 超时不在这里数
//!
//! 两分钟的上限在 [`crate::pairing::PAIR_REQUEST_TTL`]，由桌子的 `expire` 管；这条连接自己的读超时
//! 只是让它有机会**回头看桌子**，不是配对的截止时间。两件事混成一个计时器，会让「读超时」看起来像
//! 「配对超时」，而它们该给用户看的话完全不同。

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::pairing::{Decision, Offer, Service};
use synra_protocol::ids::{RequestId, TraceId};
use synra_protocol::pairing::{PAIR_CANCEL, PAIR_RESPONSE, PairRequest, PairResponse};

/// 这条配对连接最后怎么了。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finished {
    /// 对面接受了。
    Paired,
    /// 对面拒绝了。
    Refused,
    /// 本机在对方答复前撤回了。
    Cancelled,
    /// 两分钟过去，谁也没给答复。
    TimedOut,
}

/// 发起配对失败在哪一步。
#[derive(Debug)]
pub enum DialError {
    /// 连不过去。
    Dial(String),
    /// 连上了，但请求发不出去。
    Send(String),
    /// 读不到答复，而本机也没有取消。
    Read(String),
    /// 本机未能持久化配对关系。
    Store,
}

/// 拨过去，等一个答复，必要时写记录。
///
/// # Errors
///
/// [`DialError::Dial`] 握手失败；[`DialError::Send`] 请求发不出去；
/// [`DialError::Read`] 连接断了而本机并没有取消。
pub fn dial(
    host: &crate::SharedHost,
    address: SocketAddr,
    offer: &Offer,
    data_dir: &Path,
) -> Result<Finished, DialError> {
    let (local, desk, (parts, flags)) = {
        let host = host.lock();
        (
            host.local_peer().clone(),
            host.pairing(),
            host.dialling_parts(),
        )
    };
    if desk.offer().as_ref() != Some(offer) {
        return Ok(Finished::Cancelled);
    }
    let peer = offer.peer;
    let request = PairRequest::new(
        offer.code,
        local.device_id,
        local.display_name,
        local.platform,
    );
    let now_ms = synra_store::sqlite::now_ms();
    let now = crate::reading_millis(now_ms);
    // The handshake and all error notifications run outside the kernel lock.
    let exchange = || {
        let dialled = crate::host::dial_peer(&parts, flags, address, peer, now)
            .map_err(|error| DialError::Dial(error.to_string()))?;
        // Pairing is a short exchange and must not displace a live session.
        let mut link = dialled.into_link();
        if desk.decision_for(offer.id).is_some() {
            return Ok(Finished::Cancelled);
        }
        let envelope =
            crate::messaging::pair_request(local.device_id, peer, &request, TraceId::new(), now_ms)
                .map_err(|error| DialError::Send(error.to_string()))?;
        link.send(&envelope)
            .map_err(|error| DialError::Send(error.to_string()))?;
        let finished = wait_for_answer(&desk, offer.id, &mut link)?;
        if finished == Finished::Cancelled
            && let Ok(cancel) = crate::messaging::pair_cancel(
                local.device_id,
                peer,
                TraceId::new(),
                synra_store::sqlite::now_ms(),
            )
        {
            let _ = link.send(&cancel);
        }
        Ok(finished)
    };
    let finished = exchange().inspect_err(|_| {
        let _ = desk.cancel_offer(offer.id);
    })?;
    if finished == Finished::Paired {
        if !crate::pairing_record::record_paired(
            data_dir,
            peer,
            &offer.peer_name,
            offer.peer_platform,
            Some(address.to_string()),
            now_ms,
        ) {
            return Err(DialError::Store);
        }
        desk.recorded();
    }
    Ok(finished)
}

fn wait_for_answer(
    desk: &Service,
    id: RequestId,
    link: &mut crate::link::PeerLink,
) -> Result<Finished, DialError> {
    link.set_read_timeout(Some(Duration::from_millis(200)));
    let deadline = Instant::now() + crate::pairing::PAIR_REQUEST_TTL;
    loop {
        if let Some(decision) = desk.decision_for(id) {
            return Ok(settled(decision));
        }
        if Instant::now() >= deadline {
            let _ = desk.cancel_offer(id);
            return Ok(Finished::TimedOut);
        }
        match link.receive() {
            Ok(answer) if answer.event.as_str() == PAIR_RESPONSE => {
                let accepted = answer
                    .payload
                    .as_ref()
                    .and_then(|raw| serde_json::from_str::<PairResponse>(raw.get()).ok())
                    .is_some_and(|response| response.accepted);
                let _ = desk.finish_offer(id, accepted);
            }
            Ok(answer) if answer.event.as_str() == PAIR_CANCEL => {
                let _ = desk.cancel_offer(id);
                return Ok(Finished::Cancelled);
            }
            Ok(_) | Err(crate::link::LinkError::TimedOut) => {}
            Err(error) => {
                if let Some(decision) = desk.decision_for(id) {
                    return Ok(settled(decision));
                }
                return Err(DialError::Read(error.to_string()));
            }
        }
    }
}

const fn settled(decision: Decision) -> Finished {
    match decision {
        Decision::Accepted => Finished::Paired,
        Decision::Refused => Finished::Refused,
        Decision::Cancelled => Finished::Cancelled,
        Decision::TimedOut => Finished::TimedOut,
    }
}

/// 把码读出来，供外壳展示。
///
/// # Errors
///
/// 桌上没有本机发起的请求。
pub fn code_of(desk: &Service) -> Option<synra_protocol::pairing::PairCode> {
    desk.offer().map(|offer| offer.code)
}
