# Synra for Rust

Synra connects paired devices on a local network. A host manages discovery, transfers,
storage and permissions. Plugins run as WebAssembly components and request capabilities
through the host.

[Documentation](https://synra-app.dev/) · [Write a plugin](https://synra-app.dev/plugins/getting-started) · [Source](https://github.com/synra-rs/synra-core)

## Choose a package

| Goal | Packages |
| --- | --- |
| Build a plugin | `synra-plugin-cli`, `synra-plugin-sdk` |
| Embed the runtime | `synra-core`, `synra-plugin-host`, `synra-plugin-api`, `synra-plugin-ui`, `synra-wit-codegen` |
| Manage device connections and permissions | `synra-net`, `synra-protocol`, `synra-capability`, `synra-control`, `synra-ipc` |
| Integrate host services | `synra-store`, `synra-platform`, `synra-observe`, `synra-registry`, `synra-fetch` |
| Test a host | `synra-testkit`, `synra-testkit-alloc` |

## Create a plugin

```sh
rustup toolchain install 1.99.1 --profile minimal --component clippy,rustfmt --target wasm32-unknown-unknown
cargo +1.99.1 install synra-plugin-cli --version '=0.3.1' --locked
synra-plugin new @acme/hello --template native --dir hello
cd hello
synra-plugin build
synra-plugin verify --dir dist
```

## Upgrading to 0.3.1

Hosts using `wasm-runtime` should use 0.3.1 or later. The 0.3.0 package looked for
its WIT file outside the crate when this feature was enabled. Version 0.3.1 reads
the bundled contract, so a separate source checkout is unnecessary.

Use the same release for the host, CLI and SDK. New projects pin the matching SDK
automatically. For an existing plugin, update `synra-plugin-sdk` to `=0.3.1`, retain
any enabled features, refresh the lockfile and rebuild the component. Check the
manifest permissions for file operations and device actions before installing it.

The Rust libraries target Rust 1.88 or later. See the
[release policy](https://github.com/synra-rs/synra-core/blob/v0.3.1/STABILITY.md)
for compatibility across minor releases.
