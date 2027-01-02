//! Compile the windowless host with the app's toolchain, then verify its actual dependency tree.
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

pub(crate) fn check_sibling_app(root: &Path) -> bool {
    let required = std::env::var_os("SYNRA_REQUIRE_NATIVE").is_some();
    match check(root, required) {
        Ok(Some(version)) => {
            println!(
                "ok    native synra-host uses the released kernel without GUI dependencies ({version})"
            );
            true
        }
        Ok(None) => {
            println!("SKIP  native app checkout is absent, no native integration was verified");
            true
        }
        Err(error) => {
            println!("FAIL  native host: {error}");
            false
        }
    }
}

fn native_checkout(root: &Path, required: bool) -> Result<Option<PathBuf>, String> {
    let parent = root.parent().ok_or("missing parent of workspace")?;
    // CI uses an explicit alias. The local checkout normally follows the repository name.
    let ci = parent.join("synra-native");
    let app = if ci.exists() {
        ci
    } else {
        parent.join("synra")
    };
    if !app.exists() && !required {
        return Ok(None);
    }
    for relative in [
        "Cargo.toml",
        "crates/host/Cargo.toml",
        "rust-toolchain.toml",
    ] {
        let path = app.join(relative);
        if !path.is_file() {
            return Err(format!("missing {}", path.display()));
        }
    }
    Ok(Some(app))
}

fn check(root: &Path, required: bool) -> Result<Option<String>, String> {
    let Some(app) = native_checkout(root, required)? else {
        return Ok(None);
    };
    // Cargo can prepend its own toolchain directory to PATH. Select the
    // checkout's override through rustup even when launched by cargo run.
    let active = run(&app, &["show", "active-toolchain"])?;
    let toolchain = active
        .split_whitespace()
        .next()
        .ok_or("no native toolchain")?;
    let version = run(&app, &["run", toolchain, "rustc", "-V"])?;
    let metadata = run(
        &app,
        &[
            "run",
            toolchain,
            "cargo",
            "metadata",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
        ],
    )?;
    let release = host_release(&metadata)?;
    run(
        &app,
        &[
            "run",
            toolchain,
            "cargo",
            "check",
            "--locked",
            "-p",
            "synra-host",
        ],
    )?;
    let tree = run(
        &app,
        &[
            "run",
            toolchain,
            "cargo",
            "tree",
            "--locked",
            "-p",
            "synra-host",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--color",
            "never",
        ],
    )?;
    check_tree(&tree, &release)?;
    Ok(Some(format!("synra-core {release}, {}", version.trim())))
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
    req: String,
    source: Option<String>,
}

// The host pins an already published release. A candidate being checked by
// this workspace cannot appear in the host's crates.io lockfile yet.
fn host_release(metadata: &str) -> Result<String, String> {
    let metadata: Metadata = serde_json::from_str(metadata).map_err(|e| e.to_string())?;
    let host = metadata
        .packages
        .iter()
        .find(|p| p.name == "synra-host")
        .ok_or("missing synra-host in native workspace")?;
    let kernel = host
        .dependencies
        .iter()
        .find(|d| d.name == "synra-core")
        .ok_or("missing direct synra-core dependency")?;
    let release = kernel
        .req
        .strip_prefix('=')
        .ok_or("pin synra-core to an exact release")?;
    for dep in &host.dependencies {
        if dep.name.starts_with("synra-")
            && (dep.source.as_deref() != Some(CRATES_IO) || dep.req != kernel.req)
        {
            return Err(format!("expected {} ={release} from crates.io", dep.name));
        }
    }
    Ok(release.to_owned())
}

fn run(app: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("rustup")
        .args(args)
        .current_dir(app)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("CARGO")
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn check_tree(tree: &str, release: &str) -> Result<(), String> {
    let mut found = false;
    for line in tree.lines() {
        match line.split_whitespace().next() {
            Some("gpui" | "gpui_platform" | "tauri" | "wry" | "webview2-com" | "webkit2gtk") => {
                return Err(format!("GUI dependency in synra-host: {line}"));
            }
            Some(name) if name.starts_with("synra-") && name != "synra-host" => {
                let expected = format!("{name} v{release}");
                // Cargo annotates path and Git sources, and marks repeated subtrees with (*).
                if line.strip_suffix(" (*)").unwrap_or(line) != expected {
                    return Err(format!("expected registry {expected}, found {line}"));
                }
                found |= name == "synra-core";
            }
            _ => {}
        }
    }
    if found {
        Ok(())
    } else {
        Err("synra-host did not load synra-core".into())
    }
}

#[cfg(test)]
mod tests {
    use super::{CRATES_IO, check_tree, host_release, native_checkout};
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn absent_checkout_is_only_optional_for_local_core_checks() {
        let missing = Path::new("absent-fixture/synra-core");
        assert!(native_checkout(missing, true).is_err());
        assert_eq!(native_checkout(missing, false), Ok(None));
    }

    #[test]
    fn read_the_hosts_own_release_and_require_consistent_registry_pins() {
        let metadata = |req: &str, other: &str, source: Option<&str>| {
            json!({"packages": [{"name": "synra-host", "dependencies": [
                {"name": "synra-core", "req": req, "source": CRATES_IO},
                {"name": "synra-store", "req": other, "source": source}
            ]}]})
            .to_string()
        };
        let pinned = "=0.2.0";
        assert_eq!(
            host_release(&metadata(pinned, pinned, Some(CRATES_IO))),
            Ok("0.2.0".into())
        );
        assert!(host_release(&metadata("^0.2", "^0.2", Some(CRATES_IO))).is_err());
        assert!(host_release(&metadata(pinned, "=0.2.1", Some(CRATES_IO))).is_err());
        assert!(host_release(&metadata(pinned, pinned, None)).is_err());
        assert!(host_release(&metadata(pinned, pinned, Some("git+https://example.org"))).is_err());
    }

    #[test]
    fn require_matching_registry_kernel_and_reject_a_gui() {
        let kernel = "synra-core v0.2.0";
        let check = |tree: &str| check_tree(tree, "0.2.0");
        let valid = format!("synra-host v0.1.0\n{kernel}\n{kernel} (*)");
        assert!(check(&valid).is_ok());
        for invalid in ["gpui v0.3.0", "synra-core v0.2.1", "synra-net v0.2.1"] {
            assert!(check(&format!("{valid}\n{invalid}")).is_err());
        }
        assert!(check(&format!("{kernel} (../synra-core)")).is_err());
        assert!(check(&format!("{kernel} (https://example.org/core#1234)")).is_err());
        assert!(check("synra-host v0.1.0").is_err());
    }
}
