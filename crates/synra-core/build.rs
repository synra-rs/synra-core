//! Captures source control metadata for `synra-core` at compile time.

use std::{path::Path, process::Command};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

fn git(cwd: &str, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("--no-optional-locks")
        .args(args)
        .current_dir(cwd)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!value.is_empty()).then_some(value)
}

// Cargo treats a missing input as dirty on every build. Resolve the actual
// worktree paths through Git, including the branch ref changed by a commit.
fn watch_checkout(root: &str) {
    let watch = |name: &str| {
        let path = Path::new(root).join(name);
        if !name.contains(['\n', '\r']) && path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    };
    let reference = git(root, &["symbolic-ref", "--quiet", "HEAD"]);
    for name in ["HEAD", "index", "logs/HEAD", "packed-refs"]
        .into_iter()
        .chain(reference.as_deref())
    {
        if let Some(path) = git(root, &["rev-parse", "--git-path", name]) {
            watch(&path);
        }
    }

    // The dirty flag includes unstaged edits. Watching only the index would
    // miss those, while watching the entire root would include target/.
    if let Some(files) = git(root, &["ls-files", "-z"]) {
        files.split_terminator('\0').for_each(watch);
    }
}

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let git_root = git(&manifest_dir, &["rev-parse", "--show-toplevel"])
        .unwrap_or_else(|| manifest_dir.clone());
    let hash = git(&git_root, &["rev-parse", "HEAD"]).unwrap_or_default();
    let short_hash = hash.chars().take(7).collect::<String>();
    let branch = git(&git_root, &["rev-parse", "--abbrev-ref", "HEAD"]).unwrap_or_default();
    let commit_time = git(&git_root, &["log", "-1", "--format=%cI"]).unwrap_or_default();
    let dirty = git(
        &git_root,
        &["status", "--porcelain", "--untracked-files=no"],
    )
    .is_some();
    let build_time = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| String::new());

    println!("cargo:rustc-env=SYNRA_CORE_GIT_HASH={hash}");
    println!("cargo:rustc-env=SYNRA_CORE_GIT_SHORT_HASH={short_hash}");
    println!("cargo:rustc-env=SYNRA_CORE_GIT_BRANCH={branch}");
    println!("cargo:rustc-env=SYNRA_CORE_COMMIT_TIME={commit_time}");
    println!("cargo:rustc-env=SYNRA_CORE_BUILD_TIME={build_time}");
    println!("cargo:rustc-env=SYNRA_CORE_GIT_DIRTY={dirty}");
    watch_checkout(&git_root);
}
