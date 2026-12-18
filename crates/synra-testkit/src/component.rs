//! Small executable fixtures encoded against the complete production plugin world.

/// A guest that provides every required entry point, with no imported host functions.
/// Its callbacks succeed with empty outcomes; `can-handle` returns an empty string.
///
/// # Errors
/// Returns the assembler or WIT encoder diagnostic if the fixture cannot be built.
pub fn inert_component() -> Result<Vec<u8>, String> {
    deactivation_component(false)
}

/// A complete production-world guest whose deactivation either returns or loops forever.
///
/// # Errors
/// Returns the assembler or WIT encoder diagnostic.
pub fn deactivation_component(looping: bool) -> Result<Vec<u8>, String> {
    let deactivate = if looping {
        "(loop $spin (br $spin))"
    } else {
        ""
    };
    lifecycle("", "(i32.const 0)", deactivate, "unreachable")
}

/// Store the real activation configuration under `activation`. The call returns
/// the host result, so a refusal is observable during activation.
///
/// # Errors
/// Returns the assembler or WIT encoder diagnostic.
pub fn storage_component() -> Result<Vec<u8>, String> {
    lifecycle(
        r#"(import "synra:plugin/host@1.0.0" "storage-set" (func $save (param i32 i32 i32 i32 i32)))"#,
        r#"(call $save (i32.const 2048) (i32.const 10) (local.get 0) (local.get 1) (i32.const 512))
           (i32.const 512)"#,
        "",
        "unreachable",
    )
}

/// Build a component whose only custom export is the body of views.read.
/// The fixture controls the raw result so tests can represent invalid variants.
///
/// # Errors
/// Returns the assembler or WIT encoder diagnostic.
pub fn view_read_component(read: &str) -> Result<Vec<u8>, String> {
    lifecycle("", "(i32.const 0)", "", read)
}

fn lifecycle(
    imports: &str,
    activate: &str,
    deactivate: &str,
    read: &str,
) -> Result<Vec<u8>, String> {
    let module = with_views(
        &format!(
            r#"(module
      {imports}
      (memory (export "memory") 4)
      (data (i32.const 2048) "activation")
      (global $next (mut i32) (i32.const 8192))
      (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
        (local $ptr i32) (local.set $ptr (global.get $next))
        (global.set $next (i32.add (global.get $next) (i32.mul (local.get 3) (i32.const 4)))) (local.get $ptr))
      (func (export "synra:plugin/lifecycle@1.0.0#activate") (param i32 i32) (result i32) {activate})
      (func (export "synra:plugin/lifecycle@1.0.0#deactivate") {deactivate})
      (func (export "synra:plugin/lifecycle@1.0.0#migrate") (param i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "synra:plugin/lifecycle@1.0.0#on-tick") (param i32 i32) (result i32) (i32.const 0))
      (func (export "synra:plugin/lifecycle@1.0.0#on-event") (param i32 i32) (result i32) (i32.const 0))
      (func (export "synra:plugin/share@1.0.0#can-handle") (param i32 i32) (result i32) (i32.const 0))
      (func (export "synra:plugin/share@1.0.0#execute") (param i32 i32 i32 i32) (result i32) (i32.const 0))
      (func (export "synra:plugin/actions@1.0.0#invoke") (param i32 i32 i32 i32) (result i32) (i32.const 0)))"#
        ),
        read,
    )?;
    encode(module)
}

/// Attach the mandatory view and gesture exports to a headless WAT test module.
/// Fixtures trap on accidental view dispatch so unexpected calls fail the test.
///
/// # Errors
/// Returns a parse error if the fixture is not a single module.
pub fn headless_module(source: &str) -> Result<Vec<u8>, String> {
    with_views(source, "unreachable")
}

fn with_views(source: &str, read: &str) -> Result<Vec<u8>, String> {
    let body = source
        .trim_end()
        .strip_suffix(')')
        .ok_or("expected a complete WAT module")?;
    wat::parse_str(format!(r#"{body}
      (func (export "synra:plugin/views@1.0.0#open") (param i64 i32 i32 i32 i32 i32) (result i32) unreachable)
      (func (export "synra:plugin/views@1.0.0#read") (param i64) (result i32) {read})
      (func (export "synra:plugin/views@1.0.0#interact") (param i64 i32 i32 i32 i64 i32 i32 i32) (result i32) unreachable)
      (func (export "synra:plugin/gestures@1.0.0#sample") (param i64 i64 i32 f64 f64 f64 i32 i32) (result i32) unreachable)
      (func (export "synra:plugin/views@1.0.0#close") (param i64) unreachable))"#))
        .map_err(|error| error.to_string())
}

/// Encode custom core guest logic against the production WIT world.
///
/// # Errors
/// Returns the WIT metadata or component encoder diagnostic.
pub fn encode(mut module: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut resolve = wit_parser::Resolve::default();
    let package = resolve
        .push_str(
            "synra-plugin.wit",
            include_str!("../../../wit/synra-plugin.wit"),
        )
        .map_err(|error| error.to_string())?;
    let world = resolve
        .select_world(&[package], Some("plugin"))
        .map_err(|error| error.to_string())?;
    wit_component::embed_component_metadata(
        &mut module,
        &resolve,
        world,
        wit_component::StringEncoding::UTF8,
    )
    .map_err(|error| error.to_string())?;
    wit_component::ComponentEncoder::default()
        .module(&module)
        .map_err(|error| error.to_string())?
        .validate(true)
        .encode()
        .map_err(|error| error.to_string())
}
