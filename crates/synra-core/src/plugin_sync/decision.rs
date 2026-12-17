use super::{PluginId, PluginSetup, PluginSummary};

/// Which round of sync a message belongs to.
///
/// # Why a session identifier and not the transfer's
///
/// Because a transfer identifier is chosen by the sender and the same one may be reused, while this is chosen per
/// round and is what stops a *late* chunk from one round being absorbed into the next. Two devices that sync, are
/// interrupted, and sync again would otherwise be two conversations sharing one set of chunk numbers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SyncSessionId(String);

impl SyncSessionId {
    /// A session identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SyncSessionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What the other device says it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteState {
    /// Which plugin.
    pub plugin_id: PluginId,
    /// The version it has, or `None` when it has none.
    pub version: Option<String>,
    /// The digest of its artifact, when it has one.
    ///
    /// The comparison that matters: two devices may hold the same *version string* with different bytes — a rebuilt
    /// artifact, a hand-edited bundle — and comparing versions alone would call that "already synced".
    pub digest: Option<String>,
    /// Whether it is running there.
    pub active: bool,
}

impl RemoteState {
    /// Reads one entry of a peer's answer.
    ///
    /// # Why this is a mapping and not a `From`
    ///
    /// Because the two types are allowed to disagree — that is the point of having both. [`PluginSummary`] is what goes on the
    /// wire and must not depend on the kernel; this is the kernel's opinion of it. A `From` would read as "these are the same
    /// thing in two spellings", and the first field that means something slightly different on each side would make that a lie.
    #[must_use]
    pub fn from_summary(summary: &PluginSummary) -> Self {
        let Some(installed) = &summary.installation else {
            return Self::absent(summary.plugin_id.clone());
        };
        Self {
            plugin_id: summary.plugin_id.clone(),
            version: Some(installed.version.clone()),
            digest: installed.digest.clone(),
            active: installed.setup == PluginSetup::Enabled,
        }
    }

    /// A device that does not have the plugin at all.
    #[must_use]
    pub const fn absent(plugin_id: PluginId) -> Self {
        Self {
            plugin_id,
            version: None,
            digest: None,
            active: false,
        }
    }

    /// Whether it has the plugin in any form.
    ///
    /// ★ **A digest counts, and that is a correction rather than a convenience.**
    ///
    /// This read `self.version.is_some()`, and it was wrong about the shape the **receiving** side writes: a row whose
    /// digest the transferred file proved and whose version is empty, because a `Decision` does not carry one (round
    /// 150). Such a peer holds the artifact — the digest is precisely what says which bytes.
    ///
    /// The old answer read that as "it does not have the plugin", which is the one thing a sync decision must not get
    /// wrong: it would push the same package again on every round, forever.
    ///
    /// ★ The counter-example came from a test rather than from reasoning: `from_rows` loaded such a row and
    /// `assert!(receiver.has_it())` failed (round 161). That assertion was withdrawn then, and it is back now.
    #[must_use]
    pub const fn has_it(&self) -> bool {
        self.version.is_some() || self.digest.is_some()
    }
}
