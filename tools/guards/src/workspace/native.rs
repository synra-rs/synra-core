//! Compile the windowless host with the app's toolchain, then verify its actual dependency tree.
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) fn check_sibling_app(root: &Path) -> bool {
    let required = std::env::var_os("SYNRA_REQUIRE_NATIVE").is_some();
    match check(root, required) {
        Ok(Some(version)) => {
            println!(
                "ok    native synra-host uses this kernel without GUI dependencies ({version})"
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
    check_tree(root, &tree)?;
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

fn check_tree(root: &Path, tree: &str) -> Result<(), String> {
    let expected = root
        .join("crates/synra-core")
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let mut found = false;
    for line in tree.lines() {
        match line.split_whitespace().next() {
            Some("gpui" | "gpui_platform" | "tauri" | "wry" | "webview2-com" | "webkit2gtk") => {
                return Err(format!("GUI dependency in synra-host: {line}"));
            }
            Some("synra-core") => {
                let path = line
                    .split_once(" (")
                    .and_then(|(_, s)| s.strip_suffix(')'))
                    .ok_or_else(|| format!("expected a path dependency, found {line}"))?;
                let actual = Path::new(path).canonicalize().map_err(|e| e.to_string())?;
                if actual != expected {
                    return Err(format!("unexpected kernel at {path}"));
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
    fn check_actual_path_and_reject_a_gui_or_remote_kernel() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let kernel = root.join("crates/synra-core");
        let valid = format!(
            "synra-host v0.1.0\nsynra-core v0.2.0 ({})",
            kernel.display()
        );
        assert!(check_tree(&root, &valid).is_ok());
        assert!(check_tree(&root, &format!("{valid}\ngpui v0.3.0")).is_err());
        assert!(check_tree(&root, "synra-core v0.2.0").is_err());
        assert!(check_tree(&root, "synra-host v0.1.0").is_err());
    }
}
