# Development contracts

Current release line: **0.3.0** for libraries and the plugin author CLI.

The application has never been released. The hosts under apps/ remain unpublished and may be
refactored directly. The libraries below carry crate versions on crates.io; see the release
section for what those versions do and do not promise.

## Library boundaries

These roles describe diagnostic responsibilities. The public crates follow the 0.x versioning
policy below.

| Boundary | Libraries | Publication | Required checks |
| --- | --- | --- | --- |
| Domain | `synra-protocol`, `synra-capability`, `synra-plugin-api`, `synra-net`, `synra-store`, `synra-core`, `synra-plugin-host` | crates.io | Public domain errors are classified at the Synra boundary; API guard, compiler and actual callers |
| Adapter | `synra-observe`, `synra-platform`, `synra-plugin-ui`, `synra-ipc`, `synra-control`, `synra-plugin-sdk`, `synra-testkit`, `synra-testkit-alloc`, `synra-fetch`, `synra-registry` | crates.io | Host integration, typed contracts, compiler and actual callers |

Application hosts and internal development tools: **Unpublished**.

## Released crate versions

The 0.3.0 release contains nineteen packages. Publish them together in dependency order.

`synra-protocol`, `synra-wit-codegen`, `synra-store`, `synra-capability`, `synra-observe`, `synra-net`,
`synra-plugin-api`, `synra-registry`, `synra-plugin-ui`, `synra-plugin-host`, `synra-plugin-sdk`,
`synra-platform`, `synra-control`, `synra-ipc`, `synra-core`, `synra-fetch`, `synra-testkit-alloc`,
`synra-testkit`, `synra-plugin-cli`.

A version on crates.io is immutable, so a published crate is never rewritten. It does not establish
a compatibility promise: changes still update every actual caller, mirror and test together. Release
a new version, with a minor bump on the 0.x line for a breaking change, and republish the dependants
in dependency order.

`synra-wit-codegen` sits under tools/ but is released because the host's build script depends on it;
a build dependency must resolve from the registry. The native host uses the published fetch client
and test fixtures. Install the matching CLI with `cargo install synra-plugin-cli --version '=0.3.0' --locked`.
New projects pin the same SDK version as the CLI. Local paths are confined to this workspace.

A crate that reads the plugin contract carries its own copy of `wit/synra-plugin.wit`, because
`cargo package` ships only files inside the crate directory. Edit the interfaces under `wit/source/`
and regenerate the combined contract and crate copies with `synra-wit-codegen`.

## Refactoring and encapsulation

- Exhaustive enums, public DTO fields, container choices and required trait methods may change.
- Use private state and checked entry points where domain or security invariants require them.
- Read-only data snapshots may expose fields and containers directly.
- Choose non_exhaustive for a concrete boundary reason; the guard neither requires nor forbids it.
- Do not expose an unclassified dependency error through a shared domain interface. Callers need
  machine-readable failure categories; implementation errors are translated at the owning boundary.

## Checks that remain mandatory

- Dependency direction stays enforced by tools/guards: protocol types have no IO or GUI dependencies,
  and the kernel is independent of the desktop shell.
- Capability checks, authentication, namespace ownership, resource limits, sandbox paths and task
  cancellation retain their runtime checks and refusal tests.
- Workspace lints continue to reject unsafe code, production panic paths and lock mistakes.
  The isolated counting-allocator test crate keeps its explicit unsafe exception.
- WIT host functions require capability or ungated annotations. Contract mirrors and generated
  resources are checked against their owning source.
- Allocation budgets stay in the actual hot_paths and hot_path_alloc tests. Do not raise a budget
  to accommodate an uninvestigated regression.
- API and protocol changes compile real callers, including the sibling app and JS consumers where
  applicable, and cover real Wasm, database or transport boundaries.

## What synra-error-guard checks

Run cargo run --locked -p synra-error-guard -- . from this workspace.

The guard parses shared domain declarations and public signatures for unclassified dependency
errors, reports unreadable or invalid sources, and reads the whole declared library catalogue.
Tests compare that catalogue with actual Cargo workspace metadata and this document. A missing or
duplicate library cannot silently escape classification. IO failures do not become successful scans.

It does not freeze signature snapshots, forbid DTO containers, require compatibility annotations
or infer publication from pub. Name resolution, macro expansion, security semantics and actual
consumer compatibility remain compiler, integration-test and review responsibilities.

## Verification frequency

Run targeted compilation, lint and affected tests during development; run applicable phase gates
when a coherent change is ready. Reuse unchanged passing checks and retain diagnostic evidence.
Regularly remove confirmed unused build variants, temporary directories and failed outputs while
preserving source, runtime data and useful dependency caches. Check available space before large
links as an additional preflight, not as the trigger for routine cleanup.
