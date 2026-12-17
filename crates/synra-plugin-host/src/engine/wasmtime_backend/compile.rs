//! Compiler stack ownership, independent of a desktop caller's native stack.

use crate::engine::BackendError;
use parking_lot::Mutex;
use wasmtime::{Engine, component::Component};

// Cranelift compiling a real SDK component overflowed Windows' 1 MiB main stack.
// This is host compiler space; the guest's separate Wasm stack limit is unchanged.
const STACK_BYTES: usize = 8 * 1024 * 1024;

// Keep only the most recent small component across review and activation.
// This bounds retained source and image, not Wasmtime's internal metadata.
const MAX_SOURCE: usize = 1024 * 1024;
const MAX_IMAGE: usize = 8 * 1024 * 1024;

struct Recent {
    bytes: Box<[u8]>,
    component: Component,
}

#[derive(Default)]
pub(super) struct Compiler {
    // Backend clones already serialize compilation. No additional worker or queue.
    recent: Mutex<Option<Recent>>,
}

impl Compiler {
    pub(super) fn compile(&self, engine: &Engine, wasm: &[u8]) -> Result<Component, BackendError> {
        let mut recent = self.recent.lock();
        if let Some(hit) = recent.as_ref()
            && Engine::same(engine, hit.component.engine())
            && hit.bytes.as_ref() == wasm
        {
            return Ok(hit.component.clone());
        }
        // Never cache a Store, instance, import policy, identity or grant.
        *recent = None;
        let result = std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .name("synra-wasm-compile".to_owned())
                .stack_size(STACK_BYTES)
                .spawn_scoped(scope, || {
                    Component::new(engine, wasm).map_err(|error| BackendError::Compile {
                        detail: format!("{error:#}"),
                    })
                })
                .map_err(|error| BackendError::Engine {
                    detail: format!("compiler worker could not start: {error}"),
                })?;
            worker.join().map_err(|_| BackendError::Compile {
                detail: "compiler worker panicked".to_owned(),
            })?
        })?;
        let image = result.image_range();
        if wasm.len() <= MAX_SOURCE
            && image.end.addr().saturating_sub(image.start.addr()) <= MAX_IMAGE
        {
            *recent = Some(Recent {
                bytes: wasm.into(),
                component: result.clone(),
            });
        }
        drop(recent);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::BackendKind;

    #[test]
    fn reuse_requires_exact_bytes_and_the_same_engine() {
        let compiler = Compiler::default();
        let config = super::super::engine_config(BackendKind::WasmtimeCranelift);
        let engine = Engine::new(&config).unwrap();
        let other = Engine::new(&config).unwrap();
        let wasm = wat::parse_str("(component (core module (func)))").unwrap();
        let first = compiler.compile(&engine, &wasm).unwrap();
        let second = compiler.compile(&engine, &wasm).unwrap();
        assert_eq!(first.image_range(), second.image_range());
        let different = compiler.compile(&other, &wasm).unwrap();
        assert!(Engine::same(different.engine(), &other));
        assert!(!Engine::same(different.engine(), &engine));
        assert!(compiler.compile(&other, b"invalid").is_err());
        assert!(compiler.recent.lock().is_none());
    }
}
