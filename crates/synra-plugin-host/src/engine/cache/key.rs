use super::{BackendKind, CACHED_EXTENSION};

/// What produced a compiled artefact.
///
/// Every field is an input to the bytes, which is the property the type exists to make visible: a field added here is a
/// cache that stops being wrong when the new input changes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// The digest of the `.wasm` the artefact was compiled from.
    pub artifact_digest: String,
    /// Which engine compiled it.
    pub backend: BackendKind,
    /// The engine's version.
    pub engine_version: String,
    /// The target the artefact was compiled for.
    pub target: String,
}

impl CacheKey {
    /// Builds a key.
    #[must_use]
    pub fn new(
        artifact_digest: impl Into<String>,
        backend: BackendKind,
        engine_version: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            artifact_digest: artifact_digest.into(),
            backend,
            engine_version: engine_version.into(),
            target: target.into(),
        }
    }

    /// The file name this key maps to.
    ///
    /// # Why the parts are joined with `-` and not with a path separator
    ///
    /// Because the whole point is that the name is flat. A directory per part would make an upgrade leave a tree of
    /// directories nothing ever reads again, and a sweep of this cache is a listing of one directory.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!(
            "{}-{}-{}-{}.{CACHED_EXTENSION}",
            self.artifact_digest, self.backend, self.engine_version, self.target
        )
    }

    /// Whether this key can be a file name.
    ///
    /// The separator check is the one that matters: a key containing `/` or `\` would escape the cache directory, and
    /// the digest is the field a caller is most likely to have taken from somewhere untrusted. The length check is what
    /// refuses an empty digest — `all` over an empty iterator is true, so the shape check alone would accept one.
    #[must_use]
    pub fn is_safe(&self) -> bool {
        let name = self.file_name();
        !name.is_empty()
            && !name.contains(['/', '\\', '\0'])
            && !name.contains("..")
            && !self.artifact_digest.is_empty()
            && self
                .artifact_digest
                .chars()
                .all(|character| character.is_ascii_hexdigit())
    }

    /// The key in one line, for a log.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "{} on {}/{} for {}",
            self.artifact_digest, self.backend, self.engine_version, self.target
        )
    }
}
