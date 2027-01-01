//! Page-local selection for native plugins targeting paired devices.
//! The caller supplies the authorized roster and owns all action and request state.
use crate::{DeviceTarget, Error, views::ViewError};

/// Why an authorized roster could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterError {
    /// Discard the old selection and any pending operation.
    Denied,
    /// Suspend targeting until the next successful read.
    Unavailable,
}

impl From<Error> for RosterError {
    fn from(error: Error) -> Self {
        match error.code.as_str() {
            "capabilityDenied" | "capability_denied" => Self::Denied,
            _ => Self::Unavailable,
        }
    }
}

/// A refresh can retire a selection only on positive evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// A current list is available.
    Current,
    /// The selected target was removed or went offline.
    Lost,
    /// The host could not supply a list.
    Failed(RosterError),
}

impl Refresh {
    /// Whether callers must clear their peer-specific state.
    #[must_use]
    pub const fn retired(self) -> bool {
        matches!(self, Self::Lost | Self::Failed(RosterError::Denied))
    }
}

/// Why an action is unavailable, without conflating host support with consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// This host has no adapter for the requested operation.
    Unsupported,
    /// The adapter exists but the plugin cannot use it.
    Denied,
    /// The operation can be requested. The host still checks each call.
    Available,
}

impl Access {
    /// Evaluate a capability from the host adapter inventory and current grant.
    #[must_use]
    pub fn resolve(adapters: &[String], name: &str, granted: bool) -> Self {
        if !adapters.iter().any(|item| item == name) {
            Self::Unsupported
        } else if !granted {
            Self::Denied
        } else {
            Self::Available
        }
    }

    /// Query a named platform adapter immediately before use.
    #[must_use]
    pub fn current(name: &str) -> Self {
        Self::resolve(
            &crate::host::platform_capabilities(),
            name,
            crate::host::env_can(name),
        )
    }
}

/// Check the actual target of a previously rendered control before dispatch.
///
/// # Errors
/// Rejects revoked list access, stale routes and unavailable device send grants.
pub fn require_target(id: &str) -> Result<(), ViewError> {
    if !crate::host::env_can(&format!("device:send:{id}")) {
        return Err(ViewError::Rejected);
    }
    let peers = crate::host::device_list().map_err(|_| ViewError::Stale)?;
    if peers.iter().any(|peer| peer.online && peer.id == id) {
        Ok(())
    } else {
        Err(ViewError::Stale)
    }
}

const PAGE_SIZE: usize = 6;

/// Six paired targets per page. No device is ever selected implicitly.
#[derive(Default)]
pub struct DevicePicker {
    peers: Vec<DeviceTarget>,
    start: usize,
    selected: Option<usize>,
    error: Option<RosterError>,
}

impl DevicePicker {
    /// Keep a suspended identity private. It cannot be used for new actions.
    pub fn refresh(&mut self, roster: Result<Vec<DeviceTarget>, RosterError>) -> Refresh {
        match roster {
            Ok(peers) => {
                self.error = None;
                if self.update(peers) {
                    Refresh::Lost
                } else {
                    Refresh::Current
                }
            }
            Err(error) => {
                if error == RosterError::Denied {
                    *self = Self::default();
                }
                self.error = Some(error);
                Refresh::Failed(error)
            }
        }
    }

    /// Replace the list, preserving a live selection by identity across reordering.
    fn update(&mut self, peers: Vec<DeviceTarget>) -> bool {
        let previous = self.online();
        let selected = previous.and_then(|old| {
            peers
                .iter()
                .position(|peer| peer.online && peer.id == old.id)
        });
        let lost = previous.is_some() && selected.is_none();
        if self.start >= peers.len() {
            self.start = 0;
        }
        self.selected = selected;
        self.peers = peers;
        lost
    }

    /// The last read failure, cleared on a successful refresh.
    #[must_use]
    pub const fn error(&self) -> Option<RosterError> {
        self.error
    }

    /// The selected online device in the latest roster.
    pub fn online(&self) -> Option<&DeviceTarget> {
        if self.error.is_some() {
            return None;
        }
        self.peers.get(self.selected?)
    }

    /// Clear the selection without changing the current page.
    pub const fn deselect(&mut self) {
        self.selected = None;
    }

    /// Choose a zero-based row on the visible page. Returns whether the target changed.
    /// Offline and out-of-page rows are rejected without changing the selection.
    pub fn select(&mut self, row: usize) -> Result<bool, ViewError> {
        let target = self
            .visible()
            .get(row)
            .filter(|peer| peer.online)
            .ok_or(ViewError::Rejected)?;
        if self.online().is_some_and(|old| old.id == target.id) {
            return Ok(false);
        }
        self.selected = Some(self.start + row);
        Ok(true)
    }

    /// Whether there are no paired devices, including offline devices.
    pub const fn is_empty(&self) -> bool {
        self.error.is_some() || self.peers.is_empty()
    }

    /// Only these rows can be selected, in host order.
    pub fn visible(&self) -> &[DeviceTarget] {
        if self.error.is_some() {
            return &[];
        }
        self.peers
            .get(self.start..self.peers.len().min(self.start + PAGE_SIZE))
            .unwrap_or_default()
    }

    /// Whether the next (true) or previous (false) page exists.
    pub const fn can_turn(&self, next: bool) -> bool {
        if self.error.is_some() {
            return false;
        }
        if next {
            self.start + PAGE_SIZE < self.peers.len()
        } else {
            self.start >= PAGE_SIZE
        }
    }

    /// Move one page, rejecting navigation beyond either end.
    pub const fn turn(&mut self, next: bool) -> Result<(), ViewError> {
        if !self.can_turn(next) {
            return Err(ViewError::Rejected);
        }
        if next {
            self.start += PAGE_SIZE;
        } else {
            self.start -= PAGE_SIZE;
        }
        Ok(())
    }
}

/// Bound a display label and strip controls that could reorder the target identifier.
#[must_use]
pub fn label(input: &str, limit: usize) -> String {
    let value: String = input.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .take(limit)
        .collect();
    value.trim().to_owned()
}

#[cfg(test)]
mod tests;
