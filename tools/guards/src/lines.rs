//! Run from the repository being checked. Git excludes ignored build trees and
//! nested repositories; only the listed generated artifacts bypass the limit.
use std::{fs, path::Path, process::Command};

const LIMIT: usize = 300;

fn source(name: &str) -> bool {
    if matches!(
        name,
        "wit/synra-plugin.wit"
            | "crates/synra-plugin-host/wit/synra-plugin.wit"
            | "crates/synra-plugin-sdk/wit/synra-plugin.wit"
            | "crates/synra-testkit/wit/synra-plugin.wit"
            | "tools/synra-plugin-cli/wit/synra-plugin.wit"
            | "tools/synra-wit-codegen/wit/synra-plugin.wit"
            | "crates/synra-plugin-host/src/generated/capability_table.rs"
            | "crates/synra-plugin-host/src/generated/host_trait.rs"
            | "crates/synra-plugin-sdk/src/generated/imports.rs"
            | "android/gradlew.bat"
    ) {
        return false;
    }
    matches!(
        Path::new(name).extension().and_then(|ext| ext.to_str()),
        Some(
            "rs" | "wit"
                | "kt"
                | "kts"
                | "java"
                | "swift"
                | "ps1"
                | "bat"
                | "sh"
                | "nsi"
                | "nsh"
                | "ts"
                | "mts"
                | "tsx"
                | "js"
                | "mjs"
                | "vue"
                | "css"
                | "xml"
        )
    )
}

fn inspect(root: &Path, name: &str) -> Option<String> {
    if !source(name) {
        return None;
    }
    let path = root.join(name);
    // A tracked file deleted in the working tree no longer contributes source.
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() => return Some(format!("{name}: expected a regular file")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => return Some(format!("{name}: {error}")),
        Ok(_) => {}
    }
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => return Some(format!("{name}: {error}")),
    };
    let count = text.lines().count();
    (count > LIMIT).then(|| format!("{name}: {count} lines (limit {LIMIT})"))
}

pub(super) fn check(root: &Path) -> Vec<String> {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output();
    let listing = match output {
        Ok(result) if result.status.success() => result.stdout,
        Ok(result) => {
            return vec![format!(
                "git ls-files: {}",
                String::from_utf8_lossy(&result.stderr)
            )];
        }
        Err(error) => return vec![format!("git ls-files: {error}")],
    };
    let Ok(paths) = std::str::from_utf8(&listing) else {
        return vec!["git ls-files returned a non-UTF-8 path".into()];
    };
    paths
        .split_terminator('\0')
        .filter_map(|name| inspect(root, name))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_exemptions_do_not_cover_handwritten_siblings() {
        assert!(!source("wit/synra-plugin.wit"));
        assert!(source("wit/source/types.wit"));
        assert!(source("crates/host/src/generated/tests.rs"));
        assert!(source("android/app/build.gradle.kts"));
        assert!(!source("Cargo.lock"));
    }

    #[test]
    fn includes_new_files_tests_comments_and_blank_lines_but_skips_ignored_output() {
        let path = std::env::temp_dir().join(format!("synra-lines-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        assert!(
            Command::new("git")
                .arg("init")
                .arg("-q")
                .current_dir(&path)
                .status()
                .unwrap()
                .success()
        );
        fs::write(path.join(".gitignore"), "output.kt\n").unwrap();
        fs::write(path.join("output.kt"), "\n".repeat(301)).unwrap();
        let file = path.join("test helper.rs");
        let at_limit = "// comment\r\n\r\n".repeat(150);
        fs::write(&file, &at_limit).unwrap();
        assert!(check(&path).is_empty());
        fs::write(&file, format!("{at_limit}// final")).unwrap();
        assert_eq!(check(&path), ["test helper.rs: 301 lines (limit 300)"]);
        fs::remove_dir_all(path).unwrap();
    }
}
