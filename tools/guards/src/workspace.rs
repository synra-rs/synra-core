use std::path::{Path, PathBuf};
use std::process::Command;

mod native;
pub(super) use native::check_sibling_app;

/// The declared MSRV, checked by building with that toolchain.
///
/// # Why this is a check and not a number
///
/// `rust-version` is what a downstream user with an older compiler is promised. A promise nobody runs is one that rots
/// the first time a dependency raises its own floor, and the failure then lands on that user rather than here.
pub(super) fn check_msrv(root: &Path) -> bool {
    let Some(msrv) = declared_msrv(root) else {
        println!("FAIL  the MSRV could not be read from Cargo.toml");
        return false;
    };
    let toolchain = format!("+{msrv}");

    let output = Command::new("cargo")
        .arg(&toolchain)
        .arg("check")
        .arg("--locked")
        .arg("--workspace")
        .arg("--all-targets")
        // The error filter below expects plain text even when CI forces Cargo color.
        .args(["--color", "never"])
        .current_dir(root)
        .output();

    match output {
        Ok(output) if output.status.success() => {
            println!("ok    the workspace builds on its declared MSRV ({msrv})");
            true
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // A toolchain whose components are only *partly* installed is not an MSRV failure: `cargo +X` then tries to
            // fetch the missing pieces, and a machine without network reports a download error instead. Reporting that as
            // "does not build on the MSRV" is a false accusation, and a guard that cries wolf is one people learn to
            // ignore. The distinction is the point: "could not check" and "checked and failed" are different answers.
            //
            // Every wording rustup has used is listed, because the first version of this check recognised only one of
            // them and reported a network timeout as a build failure — the exact mistake it exists to avoid.
            if [
                "component download failed",
                "error downloading file",
                "could not download file",
            ]
            .iter()
            .any(|phrase| stderr.contains(phrase))
            {
                println!("SKIP  the MSRV check needs a component that is not installed ({msrv})");
                println!(
                    "        install it once with `rustup toolchain install {msrv}` while online"
                );
                return true;
            }
            println!("FAIL  the workspace does not build on its declared MSRV ({msrv})");
            for line in stderr
                .lines()
                .filter(|line| line.starts_with("error"))
                .take(5)
            {
                println!("        {line}");
            }
            false
        }
        Err(error) => {
            // A missing toolchain is a failure rather than a skip: "could not check" and "checked and passed" are
            // different answers, and only one of them is a promise kept.
            println!("FAIL  the MSRV check could not run: {error}");
            println!("        install it with `rustup toolchain install {msrv}`");
            false
        }
    }
}

/// The `rust-version` the workspace manifest declares.
fn declared_msrv(root: &Path) -> Option<String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).ok()?;
    manifest.lines().find_map(|line| {
        line.trim()
            .strip_prefix("rust-version")
            .and_then(|rest| rest.split('"').nth(1))
            .map(str::to_owned)
    })
}

/// The workspace root: the nearest ancestor whose `Cargo.toml` declares `[workspace]`.
pub(super) fn workspace_root() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        let manifest = dir.join("Cargo.toml");
        if manifest.is_file()
            && std::fs::read_to_string(&manifest).is_ok_and(|text| text.contains("[workspace]"))
        {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}
