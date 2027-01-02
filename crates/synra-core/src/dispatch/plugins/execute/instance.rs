use super::super::{
    Arc, Backend, CallBudget, CallOutcome, Loaded, PluginId, PluginSetError, shared::Runner,
};

impl Runner {
    /// Runs the call against whichever instance the pool handed out.
    ///
    /// # Why the instance is made lazily and kept
    ///
    /// Instantiation is the expensive part, and the pool exists precisely so it is not paid per call. An instance is
    /// therefore created on the handle's first use and kept for as long as the pool holds the handle.
    ///
    /// # Why `loaded` and `backend` are passed rather than found
    ///
    /// Because **a handle is only meaningful to the pool that issued it**. Searching every loaded plugin for one that
    /// recognises a handle is how a call ends up running on another plugin's instance, and that failure is invisible:
    /// both plugins are loaded and both answers parse. Taking both arguments from the caller also keeps the borrow of
    /// one entry from reaching across the whole set.
    pub(super) fn run_on(
        backend: &Backend,
        host: &Arc<dyn synra_plugin_host::host_calls::Host>,
        loaded: &mut Loaded,
        id: &PluginId,
        handle: u64,
        work: &synra_plugin_host::Work,
        budget: CallBudget,
    ) -> Result<CallOutcome, PluginSetError> {
        if !loaded.live.contains_key(&handle) {
            match backend.instantiate(loaded.compiled.as_ref()) {
                Ok(mut instance) => {
                    // ★ The session, which is what makes the capability gate run at all.
                    //
                    // `instantiate` leaves the instance with no session, and `linker::run` refuses **every** host call
                    // when there is no session — so before this, no plugin could reach a host function and nothing was
                    // audited. The gate is the mechanism the whole capability model rests on, and it was inert.
                    //
                    // Bind a session at creation. If persisted grants change, event dispatch
                    // refreshes existing instances with the same audit buffer and rate budget.
                    instance.set_session(loaded.authority.session_for(id, host));
                    loaded.live.insert(handle, instance);
                }
                Err(error) => return Err(PluginSetError::Compile(error)),
            }
        }

        // ★ The host's own panic must not cross this boundary.
        //
        // `Cargo.toml`'s release profile sets `panic = "unwind"` and gives one reason: "插件 panic 必须能被 catch_unwind
        // 捕获". Until this was written, `catch_unwind` appeared nowhere in the workspace — so the profile was built for
        // a mechanism that did not exist, and a panic raised inside a host function called by a guest (an index, an
        // unwrap, an arithmetic overflow in a debug build) unwound straight through `call`, through the pool, and out
        // of whatever kernel thread was dispatching. One plugin's bug took the process with it.
        //
        // The call is wrapped rather than the whole dispatcher, because the instance is what has to be thrown away: a
        // panic that unwound out of the middle of a guest call leaves the store in a state nothing can reason about, so
        // reusing it would trade a loud failure for a quiet wrong answer. The handle is dropped from `live` and a later
        // call instantiates a fresh instance — which is what the pool is for.
        //
        // `AssertUnwindSafe` is required and is sound to give here: the only shared state the closure touches is the
        // instance, and that instance is discarded on the unwind path rather than observed.
        let outcome = {
            let Some(instance) = loaded.live.get_mut(&handle) else {
                return Err(PluginSetError::NoInstance { id: id.clone() });
            };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| instance.call(work, budget)))
        };

        match outcome {
            Ok(result) => {
                let outcome = result.map_err(PluginSetError::Compile)?;
                // ★ And the same rule applies when the **engine** stopped the guest, which is where it was missing.
                //
                // The panic path above discards the instance because a store that unwound out of a call cannot be reasoned
                // about. A guest that ran out of fuel, hit its memory ceiling or was interrupted by the clock is in exactly
                // that condition: it trapped **mid-execution**, and a trapped component instance cannot be entered again.
                // wasmtime answers the next call with `Trap { "cannot enter component instance" }`.
                //
                // Keeping it made one overrun permanent. Every later call to that plugin failed with a trap that says
                // nothing about the plugin and everything about the instance the kernel was holding, and the only remedy a
                // user had was to restart the app. Discarding it costs one instantiation on the next call, which is what the
                // pool exists for, and it is the difference between a plugin that misbehaved once and one that is broken.
                if outcome.is_misbehaviour() {
                    loaded.live.remove(&handle);
                }
                Ok(outcome)
            }
            Err(payload) => {
                // The instance is gone, so a later call builds a new one instead of inheriting the damage.
                loaded.live.remove(&handle);
                Ok(CallOutcome::Trap {
                    detail: panic_detail(payload.as_ref()),
                })
            }
        }
    }
}

/// A sentence describing a caught panic, for the plugin author and for the audit record.
///
/// The payload is `Box<dyn Any + Send>` because that is what `catch_unwind` hands back. The two shapes it takes in
/// practice are a `&str` (a `panic!("...")` with a literal) and a `String` (a formatted one); anything else is a
/// payload the caller chose, and saying so is better than guessing at a `Debug` rendering that may itself panic.
fn panic_detail(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        return format!("the host panicked: {message}");
    }
    if let Some(message) = payload.downcast_ref::<String>() {
        return format!("the host panicked: {message}");
    }
    "the host panicked with a payload that is neither a string nor a string slice".to_owned()
}
