//! Correlation for serialized guest callbacks. Times use the host monotonic clock.
use std::collections::VecDeque;

/// A peer-scoped wire ID with plugin-specific data.
pub struct Request<T> {
    /// Device that may complete this request.
    pub peer: String,
    /// Wire ID, distinct from any local UI identifier.
    pub id: String,
    /// Plugin-defined operation or result.
    pub kind: T,
    /// Exclusive deadline in milliseconds.
    pub until: u64,
}

impl<T> Request<T> {
    /// Start a bounded wait.
    #[must_use]
    pub fn new(peer: &str, id: String, kind: T, now: u64, duration: u64) -> Self {
        Self {
            peer: peer.into(),
            id,
            kind,
            until: now.saturating_add(duration),
        }
    }

    /// Check all routing keys before interpreting the reply.
    #[must_use]
    pub fn accepts(&self, peer: &str, id: &str, now: u64) -> bool {
        self.peer == peer && self.id == id && now < self.until
    }
}

/// A bounded replay cache. Live entries are never evicted to admit new work.
pub struct ReplayWindow<T, const LIMIT: usize>(VecDeque<Request<T>>);

impl<T, const LIMIT: usize> Default for ReplayWindow<T, LIMIT> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

/// The result of looking up a request before performing a side effect.
pub enum Admission<'a, T> {
    /// The action was run once and recorded.
    New(&'a T),
    /// The caller must check its payload against the existing operation.
    Repeat(&'a T),
    /// All slots are live.
    Full,
}

impl<T, const LIMIT: usize> ReplayWindow<T, LIMIT> {
    /// Invoke the action only for a new request with room for its result.
    /// An unsupported action returning `None` does not occupy a slot.
    pub fn admit(
        &mut self,
        peer: &str,
        id: &str,
        now: u64,
        duration: u64,
        run: impl FnOnce() -> Option<T>,
    ) -> Option<Admission<'_, T>> {
        self.0.retain(|r| now < r.until);
        if let Some(index) = self.0.iter().position(|r| r.accepts(peer, id, now)) {
            return Some(Admission::Repeat(&self.0.get(index)?.kind));
        }
        if self.0.len() >= LIMIT {
            return Some(Admission::Full);
        }
        self.0
            .push_back(Request::new(peer, id.into(), run()?, now, duration));
        Some(Admission::New(&self.0.back()?.kind))
    }

    /// Locate a live result to complete from a private host ticket.
    pub fn pending(
        &mut self,
        peer: &str,
        now: u64,
        matches: impl Fn(&T) -> bool,
    ) -> Option<&mut Request<T>> {
        self.0
            .iter_mut()
            .find(|r| r.peer == peer && now < r.until && matches(&r.kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_or_full_windows_never_repeat_the_action() {
        let mut seen = ReplayWindow::<u32, 1>::default();
        assert!(matches!(
            seen.admit("a", "x", 1, 10, || Some(7)),
            Some(Admission::New(7))
        ));
        assert!(matches!(
            seen.admit("a", "x", 2, 10, || panic!()),
            Some(Admission::Repeat(7))
        ));
        assert!(matches!(
            seen.admit("b", "x", 2, 10, || panic!()),
            Some(Admission::Full)
        ));
        assert!(seen.pending("b", 3, |_| true).is_none());
        assert!(seen.pending("a", 11, |_| true).is_none());
        assert!(matches!(
            seen.admit("b", "x", 11, 10, || Some(8)),
            Some(Admission::New(8))
        ));
    }
}
