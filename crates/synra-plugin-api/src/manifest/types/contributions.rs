//! Declarative navigation. Each slot has exactly one possible destination per
//! plugin today, so multiple entries would only duplicate the same command.
use super::{MAX_TITLE_LEN, Manifest};
use crate::manifest::{ManifestError, validate_action_name};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Actions shown outside a running guest's view tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contributions {
    /// Opens the contributing plugin's own view.
    #[serde(
        rename = "home.actions",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub home: Vec<SlotAction>,
    /// Opens the host inbox from the contributing plugin's toolbar.
    #[serde(
        rename = "plugin.actions",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub plugin: Vec<SlotAction>,
}

/// A host-rendered navigation action with stable identity within its slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlotAction {
    /// Stable identifier, independent of version or language.
    pub id: String,
    /// Visible fallback label.
    pub title: String,
    /// Host asset, never a path.
    pub icon: ActionIcon,
    /// Supported host surfaces.
    pub platforms: Vec<ActionPlatform>,
    /// Initial home preference. Users may override it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_visible: bool,
    /// Navigation destination checked against the slot.
    pub command: ActionCommand,
}

/// Host surface, independent of which system permissions are granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActionPlatform {
    /// Desktop UI.
    Desktop,
    /// Mobile UI.
    Mobile,
}

/// The complete set of operations a static shortcut can request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionCommand {
    /// Open only the declaring plugin.
    #[serde(rename = "open")]
    Open,
    /// Navigate to the host inbox without exposing its contents to the guest.
    #[serde(rename = "host.openInbox")]
    OpenInbox,
}

/// Semantic host glyphs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionIcon {
    /// Application window.
    Application,
    /// Two opposing arrows.
    ArrowLeftRight,
    /// Incoming files.
    Inbox,
    /// Keyboard shortcuts.
    Keyboard,
}

impl Contributions {
    pub(super) const fn is_empty(&self) -> bool {
        self.home.is_empty() && self.plugin.is_empty()
    }

    pub(in crate::manifest) fn validate(
        &self,
        has_view: bool,
        locales: Option<&Map<String, Value>>,
    ) -> Result<(), ManifestError> {
        if !self.is_empty() && !has_view {
            return Err(invalid("navigation requires runtime.view"));
        }
        for command in [ActionCommand::Open, ActionCommand::OpenInbox] {
            let entries = self.slot(command);
            if entries.len() > 1 {
                return Err(invalid("only one action per slot is supported"));
            }
            if let Some(action) = entries.first() {
                validate_action_name(&action.id)?;
                check_label(&action.title)?;
                if action.command != command
                    || (action.default_visible && command != ActionCommand::Open)
                {
                    return Err(invalid("invalid command or visibility for slot"));
                }
                match action.platforms.as_slice() {
                    [_] => {}
                    [a, b] if a != b => {}
                    _ => return Err(invalid("expected distinct action platforms")),
                }
            }
            for locale in locales.into_iter().flat_map(Map::values) {
                if let Some(value) = locale.get(command.translation()) {
                    check_label(
                        value
                            .as_str()
                            .ok_or_else(|| invalid("expected a translated label"))?,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn slot(&self, command: ActionCommand) -> &[SlotAction] {
        match command {
            ActionCommand::Open => &self.home,
            ActionCommand::OpenInbox => &self.plugin,
        }
    }
}

impl ActionCommand {
    const fn translation(self) -> &'static str {
        match self {
            Self::Open => "homeAction",
            Self::OpenInbox => "pluginAction",
        }
    }
}

impl Manifest {
    /// Resolve a validated, platform-specific action and its localised label.
    /// The host must separately check current activation and view support.
    #[must_use]
    pub fn slot_action(
        &self,
        command: ActionCommand,
        platform: ActionPlatform,
        locale: &str,
    ) -> Option<(&SlotAction, &str)> {
        self.runtime.view.as_ref()?;
        let [entry] = self.contributes.slot(command) else {
            return None;
        };
        if entry.command != command || !entry.platforms.contains(&platform) {
            return None;
        }
        let title = self
            .localised(command.translation(), locale)
            .unwrap_or(&entry.title);
        Some((entry, title))
    }
}

fn invalid(reason: &str) -> ManifestError {
    ManifestError::Malformed(format!("contributes: {reason}"))
}

fn check_label(label: &str) -> Result<(), ManifestError> {
    if label.trim().is_empty() || label.chars().count() > MAX_TITLE_LEN
        || label.chars().any(|ch| ch.is_control() || matches!(ch,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(invalid("invalid navigation label"));
    }
    Ok(())
}
