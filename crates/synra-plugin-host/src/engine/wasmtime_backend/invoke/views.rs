//! Decode guest-owned lists before post-return. Generated owned bindings would copy
//! repeated references before the host could inspect their lengths.
use super::super::StoreData;
use super::super::bindings::synra::plugin::types::{
    Interaction, ViewContext, ViewError, ViewInput as Payload,
};
use super::{CallFailure, CallOutcome, EngineInstance};
use synra_plugin_api::view::{
    MAX_SUBMISSION_BYTES, ViewCall, ViewEffect, ViewInput, valid_submission,
};
use wasmtime::Store;
use wasmtime::component::{ComponentNamedList, ComponentType, Func, Lift, Lower, WasmList};

#[derive(ComponentType, Lift)]
#[component(variant)]
enum GuestEffect {
    #[component(name = "unchanged")]
    Unchanged,
    #[component(name = "refresh")]
    Refresh,
    #[component(name = "request-sync")]
    RequestSync(WasmList<u8>),
    #[component(name = "refresh-at")]
    RefreshAt(u64),
    #[component(name = "refresh-schedule")]
    RefreshSchedule(WasmList<u64>),
}

mod tree;
use tree::GuestTree;

impl EngineInstance {
    pub(super) fn invoke_view(
        &mut self,
        export: Func,
        call: &ViewCall,
    ) -> Result<CallOutcome, CallFailure> {
        match call {
            ViewCall::Open {
                id,
                entry,
                language,
                dark,
            } => {
                let context = ViewContext {
                    id: *id,
                    entry: entry.clone(),
                    language: language.clone(),
                    dark: *dark,
                };
                self.bounded(export, (context,), GuestTree::copy_bounded)
            }
            ViewCall::Read(id) => self.bounded(export, (*id,), GuestTree::copy_bounded),
            ViewCall::Close(id) => {
                self.invoke::<_, ()>(export, (*id,))?;
                Ok(CallOutcome::Ok(String::new()))
            }
            ViewCall::Interact {
                id,
                node,
                binding,
                request,
                input,
            } => {
                let input = match input {
                    ViewInput::Press => Payload::Press,
                    ViewInput::Attachment(id) => Payload::Attachment(id.to_string()),
                    ViewInput::Submitted(text) if valid_submission(text, MAX_SUBMISSION_BYTES) => {
                        Payload::Submitted(text.clone())
                    }
                    ViewInput::Submitted(_) => return Ok(refusal(ViewError::Rejected)),
                };
                let interaction = Interaction {
                    id: *id,
                    node: *node,
                    binding: binding.clone(),
                    request: *request,
                    input,
                };
                self.bounded(export, (interaction,), GuestEffect::copy_bounded)
            }
        }
    }

    fn bounded<P: ComponentNamedList + Lower, R: ComponentType + Lift>(
        &mut self,
        export: Func,
        params: P,
        copy: fn(&R, &mut Store<StoreData>) -> anyhow::Result<CallOutcome>,
    ) -> Result<CallOutcome, CallFailure> {
        let func = export
            .typed::<P, (Result<R, ViewError>,)>(&self.store)
            .map_err(CallFailure::Trap)?;
        let (answer,) = func
            .call(&mut self.store, params)
            .map_err(CallFailure::Trap)?;
        // A successful call needs post-return even when a nested list fails to lift.
        let result = match answer {
            Ok(value) => copy(&value, &mut self.store),
            Err(error) => Ok(refusal(error)),
        };
        func.post_return(&mut self.store)
            .map_err(CallFailure::Trap)?;
        result.map_err(CallFailure::Trap)
    }
}

impl GuestEffect {
    fn copy_bounded(&self, store: &mut Store<StoreData>) -> anyhow::Result<CallOutcome> {
        Ok(CallOutcome::Effect(match self {
            Self::Refresh => ViewEffect::Refresh,
            Self::RefreshAt(ms) => ViewEffect::RefreshAt(*ms),
            Self::RefreshSchedule(times) => {
                anyhow::ensure!(
                    times.len() <= synra_plugin_api::view::MAX_REFRESH_TIMES,
                    "too many refresh deadlines"
                );
                ViewEffect::RefreshSchedule(
                    times
                        .as_le_slice(&*store)
                        .iter()
                        .copied()
                        .map(u64::from_le)
                        .collect(),
                )
            }
            Self::Unchanged => ViewEffect::Unchanged,
            Self::RequestSync(bytes) => {
                anyhow::ensure!(bytes.len() == 36, "invalid sync request size");
                let raw = std::str::from_utf8(bytes.as_le_slice(&*store))?;
                let id = raw.parse::<synra_protocol::RequestId>()?;
                anyhow::ensure!(id.to_string() == raw, "invalid sync request");
                ViewEffect::RequestSync(id)
            }
        }))
    }
}

pub(super) fn refusal(error: ViewError) -> CallOutcome {
    let code = match error {
        ViewError::Unavailable => "notImplemented",
        ViewError::Stale => "staleView",
        ViewError::Rejected => "viewRejected",
    };
    CallOutcome::Failed {
        code: code.into(),
        message: "guest refused the view call".into(),
        details: None,
    }
}
