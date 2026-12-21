//! Page-local selection for native plugins targeting paired computers.
//! The caller supplies the authorized roster and owns all action and request state.
use crate::{DeviceKind, DeviceTarget, Error, views::ViewError};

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
    /// The selected desktop was removed or went offline.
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

const PAGE_SIZE: usize = 6;

/// Six desktop targets per page. No device is ever selected implicitly.
#[derive(Default)]
pub struct DesktopPicker {
    peers: Vec<DeviceTarget>,
    start: usize,
    selected: Option<usize>,
    error: Option<RosterError>,
}

impl DesktopPicker {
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
    fn update(&mut self, mut peers: Vec<DeviceTarget>) -> bool {
        peers.retain(|peer| matches!(peer.kind, DeviceKind::Desktop));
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

    /// The selected online computer in the latest roster.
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

    /// Whether there are no paired computers, including offline computers.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DevicePlatform;

    fn peer(id: usize, online: bool) -> DeviceTarget {
        DeviceTarget {
            id: id.to_string(),
            name: "Office".into(),
            kind: DeviceKind::Desktop,
            platform: DevicePlatform::Desktop,
            online,
        }
    }

    #[test]
    fn suspended_identity_requires_revalidation_and_denial_retires_it() {
        let mut picker = DesktopPicker::default();
        picker.refresh(Ok(vec![peer(1, true)]));
        picker.select(0).unwrap();
        assert!(!picker.refresh(Err(RosterError::Unavailable)).retired());
        assert!(picker.online().is_none());
        assert!(picker.visible().is_empty());
        assert!(picker.select(0).is_err());
        picker.refresh(Ok(vec![peer(2, true), peer(1, true)]));
        assert_eq!(picker.online().unwrap().id, "1");
        assert!(picker.refresh(Err(RosterError::Denied)).retired());
        picker.refresh(Ok(vec![peer(1, true)]));
        assert!(picker.online().is_none());
    }

    #[test]
    fn reorder_follows_identity_and_reconnection_needs_a_new_choice() {
        let mut picker = DesktopPicker::default();
        assert!(!picker.update(vec![peer(1, true), peer(2, true)]));
        assert!(picker.online().is_none());
        assert!(picker.select(1).unwrap());
        assert!(!picker.update(vec![peer(2, true), peer(1, true)]));
        assert_eq!(picker.online().unwrap().id, "2");
        assert!(!picker.select(0).unwrap());
        assert!(picker.update(vec![peer(2, false), peer(1, true)]));
        assert!(picker.select(0).is_err());
        assert!(!picker.update(vec![peer(2, true)]));
        assert!(picker.online().is_none());
        assert!(picker.select(0).unwrap());
        assert!(picker.update(vec![]));
        assert!(picker.online().is_none());
    }

    #[test]
    fn hidden_rows_are_rejected_and_a_shrinking_roster_resets_the_page() {
        let mut picker = DesktopPicker::default();
        let mut phone = peer(0, true);
        phone.kind = DeviceKind::Mobile;
        let mut devices = vec![phone];
        devices.extend((1..=7).map(|i| peer(i, true)));
        picker.update(devices);
        assert!(picker.turn(false).is_err());
        assert!(picker.select(6).is_err());
        picker.turn(true).unwrap();
        assert_eq!(picker.visible().len(), 1);
        assert!(picker.turn(true).is_err());
        picker.select(0).unwrap();
        assert_eq!(picker.online().unwrap().id, "7");
        assert!(picker.update(vec![peer(1, true)]));
        assert!(!picker.can_turn(false));
        assert_eq!(picker.visible()[0].id, "1");
    }
}
