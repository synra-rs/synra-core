use super::{
    Arc, Condvar, EVENT_TTL, ErrorCode, EventObserver, EventService, Instant, MAX_PENDING,
    MAX_QUEUED_BYTES, Mutex, Origin, Pending, PluginId, PluginSet, RequestId, State, SynraError,
    VecDeque, Weak, context,
};

impl EventService {
    /// Adapt event admission to the shared host-call error contract.
    ///
    /// # Errors
    /// The same classified refusals as emit, retaining bounded diagnostic details.
    pub fn emit_call(
        self: &Arc<Self>,
        plugin: &PluginId,
        event: &str,
        payload: &str,
    ) -> Result<(), synra_plugin_host::CallError> {
        self.emit(plugin, event, payload).map_err(|error| {
            let call = synra_plugin_host::CallError::new(error.code.as_str(), error.message);
            match error.details {
                Some(details) => call.with_details(details.to_string()),
                None => call,
            }
        })
    }
    /// Construct an inactive service. Binding it to a shared PluginSet enables delivery.
    #[must_use]
    pub fn new(db: Arc<Mutex<synra_store::SynraDb>>) -> Arc<Self> {
        Arc::new(Self {
            db,
            state: Mutex::new(State {
                runtime: None,
                plugins: Weak::new(),
                worker_running: false,
                stopping: false,
                pending: VecDeque::new(),
                subscribers: Arc::default(),
                device_subscribers: Arc::default(),
                bytes: 0,
                policies: VecDeque::new(),
                recent: VecDeque::new(),
                delivered: 0,
                refused: 0,
                unhandled: 0,
                metrics: None,
                observer: None,
                remote_receipts: VecDeque::new(),
            }),
            wake: Condvar::new(),
        })
    }

    /// Install the host's observer for admitted custom events. Guest delivery keeps its own policy.
    pub fn set_observer(&self, observer: Arc<EventObserver>) {
        self.state.lock().observer = Some(observer);
    }

    pub(crate) fn bind(
        &self,
        runtime: RequestId,
        plugins: Weak<Mutex<PluginSet>>,
        metrics: Option<Arc<synra_observe::metrics::RingRecorder>>,
    ) -> Result<(), SynraError> {
        let mut state = self.state.lock();
        if state.stopping || state.runtime.is_some_and(|bound| bound != runtime) {
            return Err(refusal(
                ErrorCode::Internal,
                "an event service belongs to one runtime and cannot be reused after shutdown",
                "runtimeMismatch",
            ));
        }
        state.runtime = Some(runtime);
        state.plugins = plugins;
        state.metrics = metrics;
        drop(state);
        Ok(())
    }

    pub(crate) fn set_subscribers(
        &self,
        runtime: RequestId,
        subscribers: super::Subscribers,
        device_subscribers: super::Subscribers,
    ) {
        let mut state = self.state.lock();
        if state.runtime == Some(runtime) && !state.stopping {
            state.subscribers = subscribers;
            state.device_subscribers = device_subscribers;
        }
        drop(state);
    }

    /// Admit one local event from the currently executing guest. Success means queued, not delivered.
    ///
    /// # Errors
    /// Missing execution context, changed consent, undeclared events, invalid payloads and exhausted budgets are refused.
    pub fn emit(
        self: &Arc<Self>,
        plugin: &PluginId,
        event: &str,
        payload: &str,
    ) -> Result<(), SynraError> {
        let validated = self.validate_emission(plugin, event, payload, None)?;
        let from = self.local_id()?;
        let cause = context::cause(validated.source.runtime)
            .next()
            .ok_or_else(|| {
                refusal(
                    ErrorCode::RateLimited,
                    "the event chain exhausted its depth or emission budget",
                    "eventChainLimit",
                )
            })?;
        self.enqueue(Pending {
            event: validated.event,
            from,
            source: Origin::Local(validated.source),
            request: RequestId::new(),
            trace: synra_observe::trace_scope::current().unwrap_or_default(),
            payload: validated.value,
            bytes: payload.len(),
            deadline: Instant::now() + EVENT_TTL,
            cause,
        })
    }

    pub(super) fn enqueue(self: &Arc<Self>, pending: Pending) -> Result<(), SynraError> {
        let mut state = self.state.lock();
        self.enqueue_locked(&mut state, pending)?;
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    pub(in crate::plugin_events) fn enqueue_locked(
        self: &Arc<Self>,
        state: &mut State,
        pending: Pending,
    ) -> Result<(), SynraError> {
        if state.stopping
            || state.runtime != Some(pending.source.runtime())
            || state.plugins.strong_count() == 0
        {
            return Err(refusal(
                ErrorCode::Unsupported,
                "event delivery is not attached to this runtime",
                "workerUnavailable",
            ));
        }
        if state.pending.len() >= MAX_PENDING
            || state.bytes.saturating_add(pending.bytes) > MAX_QUEUED_BYTES
        {
            return Err(refusal(
                ErrorCode::RateLimited,
                "the event delivery queue is full",
                "eventQueueFull",
            ));
        }
        if !state.worker_running {
            state.worker_running = true;
            let service = Arc::clone(self);
            if std::thread::Builder::new()
                .name("synra-plugin-events".to_owned())
                .spawn(move || service.run())
                .is_err()
            {
                state.worker_running = false;
                return Err(refusal(
                    ErrorCode::Internal,
                    "the event worker could not start",
                    "workerUnavailable",
                ));
            }
        }
        state.bytes += pending.bytes;
        let subscribers = match &pending.source {
            Origin::Probe(recipient) => Arc::from([Arc::clone(&recipient.source)]),
            Origin::Clipboard(recipient) => Arc::from([Arc::clone(&recipient.source)]),
            Origin::Devices(_) => Arc::clone(&state.device_subscribers),
            _ => Arc::clone(&state.subscribers),
        };
        state.pending.push_back(super::Queued {
            event: pending,
            subscribers,
        });
        Ok(())
    }

    /// Stop accepting events and wake the worker to discard queued payloads.
    /// An already running guest finishes under its existing call budget; this method does not block.
    pub fn stop(&self) {
        self.state.lock().stopping = true;
        self.wake.notify_all();
    }

    /// Wait for an already stopped service to release the guest and discard its queue.
    /// Returns false if the service is still admitting work or the caller's budget expires.
    /// Call outside the instance-set and database locks.
    #[must_use]
    pub fn wait_stopped(&self, timeout: std::time::Duration) -> bool {
        let mut state = self.state.lock();
        if !state.stopping {
            return false;
        }
        self.wake
            .wait_while_for(&mut state, |s| s.worker_running, timeout);
        !state.worker_running
    }

    pub(crate) fn stop_runtime(&self, runtime: RequestId) {
        let mut state = self.state.lock();
        if state.runtime == Some(runtime) {
            state.stopping = true;
        }
        drop(state);
        self.wake.notify_all();
    }
}

pub(in crate::plugin_events) fn refusal(
    code: ErrorCode,
    message: impl Into<String>,
    kind: &str,
) -> SynraError {
    SynraError::new(code, message).with_details(serde_json::json!({"kind":kind}))
}
