//! Resolves the same index entry against its local directory or remote URL.

use std::path::{Path, PathBuf};

/// Public directory shared by an index and its archives, regardless of the local staging path.
pub(crate) fn index_directory(base: &str, id: &str) -> String {
    let root = base.trim_end_matches('/');
    match id.rsplit_once('/') {
        Some((scope, _)) => format!("{root}/{scope}"),
        None => root.to_owned(),
    }
}

/// A tarball reference from the remote index, resolved against that index's URL.
pub(crate) fn resolve_remote(index_url: &str, tarball: &str) -> Result<String, String> {
    if is_http_reference(tarball) {
        return Ok(tarball.to_owned());
    }
    check_relative_reference(tarball)?;
    if let Some(absolute) = tarball.strip_prefix('/') {
        let origin = index_url
            .split_once("://")
            .map(|(scheme, rest)| {
                let authority = rest.split('/').next().unwrap_or_default();
                format!("{scheme}://{authority}")
            })
            .ok_or_else(|| "the index URL is not absolute".to_owned())?;
        return Ok(format!("{origin}/{absolute}"));
    }
    let directory = index_url
        .rsplit_once('/')
        .map(|(directory, _)| directory)
        .ok_or_else(|| "the index URL is not absolute".to_owned())?;
    Ok(format!("{directory}/{tarball}"))
}

/// Where a tarball reference lives on disk.
pub(crate) fn local_tarball(
    directory: &Path,
    base: Option<&str>,
    tarball: &str,
) -> Result<PathBuf, String> {
    if is_http_reference(tarball) {
        let base = base.ok_or_else(|| {
            format!(
                "{tarball}: it is absolute; pass --base with the public URL to find the local file"
            )
        })?;
        let rest = tarball
            .strip_prefix(base.trim_end_matches('/'))
            .and_then(|suffix| suffix.strip_prefix('/'))
            .ok_or_else(|| format!("{tarball}: it is not under {base}"))?;
        return local_path(directory, rest);
    }
    local_path(directory, tarball)
}

fn local_path(directory: &Path, tarball: &str) -> Result<PathBuf, String> {
    check_relative_reference(tarball)?;
    if tarball.starts_with('/') || tarball.contains([':', '\\']) {
        return Err(format!("{tarball}: expected a path relative to the index"));
    }
    Ok(directory.join(tarball))
}

fn is_http_reference(tarball: &str) -> bool {
    tarball.starts_with("https://") || tarball.starts_with("http://")
}

fn check_relative_reference(tarball: &str) -> Result<(), String> {
    if tarball.is_empty() || tarball.split('/').any(|segment| segment == "..") {
        return Err(format!(
            "{tarball}: the index names a path outside its own directory"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_archives_must_stay_under_the_exact_index_directory() {
        let scope = index_directory("https://bucket.example/plugins/", "@acme/demo");
        let dir = Path::new("staging");
        for suffix in ["2/file.tgz", "/../file.tgz", "//file.tgz", "/..\\file.tgz"] {
            assert!(local_tarball(dir, Some(&scope), &format!("{scope}{suffix}")).is_err());
        }
        assert_eq!(
            local_tarball(dir, Some(&scope), &format!("{scope}/file.tgz")),
            Ok(dir.join("file.tgz"))
        );
    }
}
