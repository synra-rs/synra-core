//! Compile the windowless host with the app's toolchain, then verify its actual dependency tree.
use std::path::{Path, PathBuf};
use std::process::Command;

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
    check_tree(&tree)?;
    Ok(Some(version.trim().to_owned()))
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

fn check_tree(tree: &str) -> Result<(), String> {
    let expected = concat!("synra-core v", env!("CARGO_PKG_VERSION"));
    let mut found = false;
    for line in tree.lines() {
        match line.split_whitespace().next() {
            Some("gpui" | "gpui_platform" | "tauri" | "wry" | "webview2-com" | "webkit2gtk") => {
                return Err(format!("GUI dependency in synra-host: {line}"));
            }
            Some("synra-core") => {
                // Cargo annotates path and Git sources, and marks repeated subtrees with (*).
                if line.strip_suffix(" (*)").unwrap_or(line) != expected {
                    return Err(format!("expected registry {expected}, found {line}"));
                }
                found = true;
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
    use super::{check_tree, native_checkout};
    use std::path::Path;

    #[test]
    fn absent_checkout_is_only_optional_for_local_core_checks() {
        let missing = Path::new("absent-fixture/synra-core");
        assert!(native_checkout(missing, true).is_err());
        assert_eq!(native_checkout(missing, false), Ok(None));
    }

    #[test]
    fn require_matching_registry_kernel_and_reject_a_gui() {
        let kernel = concat!("synra-core v", env!("CARGO_PKG_VERSION"));
        let valid = format!("synra-host v0.1.0\n{kernel}\n{kernel} (*)");
        assert!(check_tree(&valid).is_ok());
        for invalid in ["gpui v0.3.0", "synra-core v0.2.0"] {
            assert!(check_tree(&format!("{valid}\n{invalid}")).is_err());
        }
        assert!(check_tree(&format!("{kernel} (../synra-core)")).is_err());
        assert!(check_tree(&format!("{kernel} (https://example.org/core#1234)")).is_err());
        assert!(check_tree("synra-host v0.1.0").is_err());
    }
}
