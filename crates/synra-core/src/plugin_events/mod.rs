//! Scoped plugin event admission and bounded asynchronous delivery through real guest entry points.

use crate::dispatch::PluginSet;
use parking_lot::{Condvar, Mutex};
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use synra_protocol::{
    DeviceId, ErrorCode, PluginId, RequestId, SynraError, TraceId, event::EventName,
};

mod approval;
pub(crate) mod context;
mod devices;
mod outbound;
mod policy;
mod probe;
pub(crate) mod remote;
mod report;
mod service;
mod validation;
mod worker;

pub use approval::{ACTION_COMPLETED, ActionApproval, ActionOutcome, ReviewAction};
pub use outbound::DeviceEvent;
pub use probe::{PluginProbe, STATUS_CHECKED};
pub(in crate::plugin_events) use service::refusal;

pub use remote::{
    MAX_REMOTE_RECEIPTS, REMOTE_RECEIPT_EVENT, REMOTE_RECEIPT_TTL, RemoteAdmission,
    answer_remote_event,
};

#[cfg(test)]
mod tests;

/// Maximum queued events for one host runtime.
pub const MAX_PENDING: usize = 128;
/// Maximum encoded payload bytes waiting for delivery.
pub const MAX_QUEUED_BYTES: usize = 8 * 1024 * 1024;
/// A queued event expires rather than running long after its producer disappeared.
pub const EVENT_TTL: Duration = Duration::from_secs(5);

/// Receives a validated custom event before guest handler dispatch. Keep host observers nonblocking.
pub type EventObserver =
    dyn Fn(&EventName, &serde_json::Map<String, serde_json::Value>) + Send + Sync;

/// The host-provided context delivered to lifecycle.on-event.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EventContext<'a> {
    event: &'a EventName,
    from: DeviceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_plugin_id: Option<&'a PluginId>,
    request_id: RequestId,
    trace_id: TraceId,
    payload: &'a serde_json::Value,
}

enum Origin {
    Devices(RequestId),
    Probe(probe::Recipient),
    Approval(approval::Recipient),
    Local(Arc<context::Execution>),
    Remote {
        reply: Option<remote::FileReply>,
        plugin: PluginId,
        peer: DeviceId,
        paired_at: i64,
        runtime: RequestId,
    },
}

impl Origin {
    fn plugin(&self) -> Option<&PluginId> {
        match self {
            Self::Devices(_) | Self::Probe(_) | Self::Approval(_) => None,
            Self::Local(execution) => Some(&execution.plugin),
            Self::Remote { plugin, .. } => Some(plugin),
        }
    }

    fn runtime(&self) -> RequestId {
        match self {
            Self::Local(execution) => execution.runtime,
            Self::Probe(recipient) => recipient.source.runtime,
            Self::Approval(recipient) => recipient.source.runtime,
            Self::Remote { runtime, .. } | Self::Devices(runtime) => *runtime,
        }
    }
}

struct Pending {
    event: EventName,
    from: DeviceId,
    source: Origin,
    request: RequestId,
    trace: TraceId,
    payload: serde_json::Value,
    bytes: usize,
    deadline: Instant,
    cause: context::Cause,
}

/// A delivery diagnostic that carries no event payload or guest return value.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    /// The published event request.
    pub request_id: RequestId,
    /// Its original trace.
    pub trace_id: TraceId,
    /// The intended handler, or none for admission/expiry/unhandled outcomes.
    pub target: Option<PluginId>,
    /// Whether a guest handler actually completed successfully.
    pub delivered: bool,
    /// Classified refusal or failure, without sensitive payload values.
    pub error: Option<ErrorCode>,
}

/// Bounded diagnostics for the event worker.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventReport {
    /// Whether the worker is still running, including an in-flight handler.
    pub worker_running: bool,
    /// Whether shutdown was requested; no further event admission is allowed.
    pub stopping: bool,
    /// Events waiting for delivery.
    pub pending: usize,
    /// Encoded payload bytes in that queue.
    pub queued_bytes: usize,
    /// Successfully completed handler calls.
    pub delivered: u64,
    /// Refused, expired or failed deliveries.
    pub refused: u64,
    /// Published events with no matching handler.
    pub unhandled: u64,
    /// Most recent delivery decisions, oldest first, at most 64 entries.
    pub recent: Vec<Delivery>,
}

type Subscribers = Arc<[Arc<context::Execution>]>;

// Keep an immutable view of eligible instances at admission. Unload and
// re-enable cannot redirect an earlier message to a new execution.
struct Queued {
    event: Pending,
    subscribers: Subscribers,
}

struct State {
    runtime: Option<RequestId>,
    plugins: Weak<Mutex<PluginSet>>,
    worker_running: bool,
    stopping: bool,
    pending: VecDeque<Queued>,
    subscribers: Subscribers,
    device_subscribers: Subscribers,
    bytes: usize,
    policies: VecDeque<Arc<policy::Policy>>,
    recent: VecDeque<Delivery>,
    delivered: u64,
    refused: u64,
    unhandled: u64,
    metrics: Option<Arc<synra_observe::metrics::RingRecorder>>,
    observer: Option<Arc<EventObserver>>,
    remote_receipts: VecDeque<remote::Receipt>,
}

/// Shared by a native host adapter and its plugin runtime; never calls a guest under a queue or DB lock.
pub struct EventService {
    db: Arc<Mutex<synra_store::SynraDb>>,
    state: Mutex<State>,
    wake: Condvar,
}
