//! The host trait and the SDK bindings, generated from the contract.
//!
//! # What each output is for
//!
//! * **The host trait** is what the kernel implements. One method per host function, with the signature the contract
//!   declares — so a function added to `wit/synra-plugin.wit` is a method the host does not have, which is a compile
//!   error rather than a call that traps.
//! * **The SDK bindings** are what a plugin author calls. The same functions, from the other side, with the import
//!   names the component model uses — so a plugin that calls a function the contract does not declare gets a compile
//!   error in its own crate rather than a trap in the kernel.
//!
//! # Why generating these is worth it, when the table was the urgent one
//!
//! The capability table was urgent because its absence had no symptom. These are the opposite: a missing host method is
//! a compile error, so a hand-written trait would be *noticed*. What it would not be is *complete* — a function the
//! contract declares and the trait forgot is one the host silently does not implement, and the component that imports it
//! fails to instantiate with a message about a missing export that names neither file.
//!
//! # What is not generated
//!
//! The bodies. A host method's body is the kernel's own logic — reading a socket, checking a quota — and a generator
//! that produced one would be producing a stub that traps, which is worse than a compile error. The trait is
//! `todo!`-free: it has no default methods, so an unimplemented one does not compile.

use crate::parse::{Contract, Function};

/// Why bindings could not be rendered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindingError {
    /// The contract has no imported interface, so there is nothing to generate a trait from.
    #[error(
        "the contract imports no interface, so there is no host surface to generate a trait for"
    )]
    NoHost,

    /// A WIT type this generator does not know how to spell in Rust.
    ///
    /// ★ A refusal rather than a fallback. A type mapped to `String` because the generator did not recognise it would
    /// compile and would be wrong: the component model would pass a list where the host expected a string, and the
    /// failure is at the boundary with no type to blame.
    #[error(
        "`{function}` uses `{wit_type}`, which this generator does not know how to spell in Rust"
    )]
    UnknownType {
        /// The function.
        function: String,
        /// The WIT type.
        wit_type: String,
    },
}

/// The Rust type a WIT type maps to.
///
/// # Why the list is short and why it refuses
///
/// Each supported type has exactly one Rust spelling. A generator that guessed at another would
/// be one whose output compiles and is wrong — and the wrongness surfaces inside the component model, where the
/// message is about a signature mismatch rather than about the type that was not understood.
fn rust_type(wit: &str, function: &str) -> Result<String, BindingError> {
    let mapped = match wit.trim() {
        "string" => "String".to_owned(),
        "bool" => "bool".to_owned(),
        "u64" => "u64".to_owned(),
        "f64" => "f64".to_owned(),
        "outcome" => "Outcome".to_owned(),
        "log-level" => "LogLevel".to_owned(),
        "device-target" => "DeviceTarget".to_owned(),
        "list<string>" => "Vec<String>".to_owned(),
        "result<list<device-target>, error>" => {
            "Result<Vec<DeviceTarget>, crate::host_calls::CallError>".to_owned()
        }
        "tuple<u64, u64>" => "(u64, u64)".to_owned(),
        other => {
            // `option<T>` is the one shape rather than a list of instantiations, because the element is itself a WIT
            // type and may nest.
            if let Some(inner) = other
                .strip_prefix("option<")
                .and_then(|rest| rest.strip_suffix('>'))
            {
                format!("Option<{}>", rust_type(inner, function)?)
            } else {
                return Err(BindingError::UnknownType {
                    function: function.to_owned(),
                    wit_type: other.to_owned(),
                });
            }
        }
    };
    Ok(mapped)
}

/// The reference types the generated code needs, and where they come from.
///
/// Emitted as a `use` rather than declared, because they are the kernel's own types: a generated `Outcome` would be a
/// second definition of the thing the plugin and the host exchange, and the two would drift at the first field added.
const REFERENCE_TYPES: &str = "\
use synra_plugin_api::{DeviceTarget, LogLevel, Outcome};";

/// Renders the trait the kernel implements.
///
/// # Errors
///
/// [`BindingError`] when the contract imports nothing, or uses a type this generator does not know.
pub fn emit_host_trait(contract: &Contract) -> Result<String, BindingError> {
    let host = contract.host().ok_or(BindingError::NoHost)?;

    let mut out = String::from(
        "// Generated by `synra-wit-codegen` from `wit/synra-plugin.wit`. Do not edit.\n\
         //\n\
         // One method per host function the contract declares. The trait has no default methods on purpose: a\n\
         // function the contract gained is a method a host does not implement, which is a compile error rather than\n\
         // a call that traps at the boundary.\n\n\
         /// What a plugin may ask the host to do.\n\
         ///\n\
         /// Every method is one function of the `host` interface. The capability each needs is in the generated\n\
         /// `capability_table`, and the gate is checked before the method is called rather than inside it — a method\n\
         /// that checked its own gate would be one a caller could forget to reach.\n\
         pub trait Host {\n",
    );

    for function in &host.functions {
        let mut params = Vec::new();
        for (name, ty) in &function.params {
            params.push(format!(
                "{}: {}",
                rust_param(name),
                rust_type(ty, &function.name)?
            ));
        }
        let returns = match &function.returns {
            Some(ty) => format!(" -> {}", rust_type(ty, &function.name)?),
            // `deactivate` returns nothing. A unit return is written as nothing rather than as `()` because the
            // component model distinguishes "returns nothing" from "returns unit", and the generated trait is what a
            // host implements against the model.
            None => String::new(),
        };

        out.push_str(&format!(
            "    /// {}\n    fn {}({}){};\n",
            doc_for(function),
            rust_ident(&function.name),
            params.join(", "),
            returns,
        ));
    }

    out.push_str("}\n\n");
    out.push_str(REFERENCE_TYPES);
    out.push('\n');
    Ok(out)
}

/// Renders the import names a build script and the suite read.
///
/// # Why this no longer renders the functions
///
/// Because it did, and the bodies were `todo!()`. The crate that links them could not call one, and the reason was
/// structural rather than unfinished: the guest side of a component-model import is generated by `wit-bindgen` from
/// the same contract, and a second hand-rolled version of that ABI is a version that can disagree with the first. The
/// SDK now generates its bindings at compile time with `wit_bindgen::generate!`, which is the generator that owns the
/// calling convention.
///
/// What is left here is the part `wit-bindgen` does *not* provide and a build script wants without compiling
/// anything: **the import names**, one constant per host function. They are written down rather than derived from the
/// Rust function's name, because the two spell the same thing differently — `device-list` becomes `device_list` and
/// `synra:plugin/host#device-list` — and a plugin that called the wrong one would trap at the boundary.
///
/// # Errors
///
/// [`BindingError::NoHost`] when the contract imports nothing.
pub fn emit_sdk_bindings(contract: &Contract) -> Result<String, BindingError> {
    let host = contract.host().ok_or(BindingError::NoHost)?;

    let mut out = format!(
        "// Generated by `synra-wit-codegen` from `wit/synra-plugin.wit`. Do not edit.\n\n\
         /// The contract package.\n\
         pub const PACKAGE: &str = \"{package}\";\n\n\
         /// The WIT contract version.\n\
         pub const PACKAGE_VERSION: &str = \"{version}\";\n\n\
         /// The interface a guest imports.\n\
         pub const HOST_INTERFACE: &str = \"{package}/{host}\";\n\n\
         /// The world a guest implements.\n\
         pub const PLUGIN_WORLD: &str = \"{package}/{world}\";\n\n",
        package = contract.package,
        version = contract.version,
        host = host.name,
        world = contract.world,
    );

    for function in &host.functions {
        let name = format!("{}_IMPORT", rust_const(&function.name));
        let import = function.import_name(&contract.package, &host.name);
        out.push_str(&format!("/// The import name for `{}`.\n", function.name));
        let declaration = format!("pub const {name}: &str = \"{import}\";");
        if declaration.len() > 100 {
            out.push_str(&format!("pub const {name}: &str =\n    \"{import}\";\n"));
        } else {
            out.push_str(&declaration);
            out.push('\n');
        }
    }

    Ok(out)
}

/// The paths the binding generator writes, relative to the contract file's directory.
///
/// The host trait, readable report and SDK constants. The complete artifact plan, including the
/// SDK's bundled WIT, is owned by [`crate::generate::artifacts`].
#[must_use]
pub const fn binding_paths() -> [&'static str; 3] {
    [
        "../crates/synra-plugin-host/src/generated/host_trait.rs",
        "GENERATED.md",
        "../crates/synra-plugin-sdk/src/generated/imports.rs",
    ]
}

/// A WIT name as a Rust identifier: `device-list` becomes `device_list`.
fn rust_ident(name: &str) -> String {
    name.replace('-', "_")
}

/// A WIT name as an upper-case constant name: `device-list` becomes `DEVICE_LIST`.
fn rust_const(name: &str) -> String {
    name.replace('-', "_").to_uppercase()
}

/// A parameter name as a Rust identifier.
///
/// The WIT name is already a valid Rust identifier once the hyphens are gone, and the two are the same word in both
/// languages — a transformation beyond that would make the generated signature unrecognisable to someone reading the
/// contract.
fn rust_param(name: &str) -> String {
    rust_ident(name)
}

/// A doc comment for a generated method.
///
/// The contract's own documentation is not carried across: the WIT parser reads annotations and skips prose, and a
/// generated method whose doc comment was a stale copy of the contract's would be a second place the sentence lives.
/// What is emitted is the one fact a caller needs — which capability the call needs — and a note that the contract has
/// the rest.
fn doc_for(function: &Function) -> String {
    match function.gate.capability() {
        Some(capability) => {
            format!(
                "`{}`. Requires `{capability}`. The contract documents it.",
                function.name
            )
        }
        None => format!(
            "`{}`. Ungated: it reads a fact about the environment.",
            function.name
        ),
    }
}

#[cfg(test)]
mod tests;
