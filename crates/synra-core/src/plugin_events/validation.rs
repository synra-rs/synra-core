//! Shared validation for local emission and outbound device events.
use super::{
    Arc, DeviceId, ErrorCode, EventName, EventService, PluginId, SynraError, context, policy,
    refusal,
};

pub(super) struct Emission {
    pub(super) source: Arc<context::Execution>,
    pub(super) event: EventName,
    pub(super) value: serde_json::Value,
}

impl EventService {
    pub(super) fn validate_emission(
        &self,
        plugin: &PluginId,
        event: &str,
        payload: &str,
        target: Option<DeviceId>,
    ) -> Result<Emission, SynraError> {
        let source = context::current()
            .filter(|execution| &execution.plugin == plugin)
            .ok_or_else(|| {
                refusal(
                    ErrorCode::CapabilityDenied,
                    "event emission requires a current guest execution",
                    "missingExecution",
                )
            })?;
        if payload.len() > synra_plugin_api::payload::MAX_PAYLOAD_BYTES {
            return Err(refusal(
                ErrorCode::PayloadTooLarge,
                "the event payload exceeds its byte budget",
                "payloadTooLarge",
            ));
        }
        let event = EventName::parse(event).map_err(policy::invalid)?;
        if !event.as_str().starts_with(&plugin.event_namespace()) {
            return Err(refusal(
                ErrorCode::CapabilityDenied,
                "a plugin may emit only its own event namespace",
                "foreignNamespace",
            ));
        }
        let payload_value: serde_json::Value = serde_json::from_str(payload).map_err(|_| {
            refusal(
                ErrorCode::InvalidArgument,
                "the event payload is not JSON",
                "invalidPayload",
            )
        })?;
        if !payload_value.is_object() {
            return Err(refusal(
                ErrorCode::InvalidArgument,
                "an event payload must be an object",
                "invalidPayload",
            ));
        }
        // The schema-less case uses the same structural and encoded-size budget.
        synra_plugin_api::payload::check_budget(&payload_value)
            .map_err(|error| policy::payload_error(&error))?;
        let (policy, grants) = self.policy(&source)?;
        let capability = match target {
            Some(peer) => format!("device:send:{peer}"),
            None => format!("event:emit:{}", event.as_str()),
        };
        policy::require(&grants, &capability)?;
        policy.emitted(event.as_str(), &payload_value)?;
        Ok(Emission {
            source,
            event,
            value: payload_value,
        })
    }

    pub(super) fn local_id(&self) -> Result<DeviceId, SynraError> {
        let db = self.db.lock();
        let identity = db.identity().map_err(policy::storage)?.ok_or_else(|| {
            refusal(
                ErrorCode::Internal,
                "this host has no persisted identity",
                "missingIdentity",
            )
        })?;
        drop(db);
        identity
            .device_id
            .parse::<DeviceId>()
            .map_err(policy::invalid)
    }

    pub(super) fn pairing(&self, peer: DeviceId) -> Result<i64, SynraError> {
        let paired = self
            .db
            .lock()
            .paired_device(&peer.to_string())
            .map_err(policy::storage)?;
        paired
            .filter(|row| !row.blocked)
            .map(|row| row.paired_at_ms)
            .ok_or_else(|| {
                refusal(
                    ErrorCode::CapabilityDenied,
                    "device unavailable",
                    "notPaired",
                )
            })
    }
}
