//! The view protocol is independent of the Wasm interface and package version.
//! Basic columns, text, status and buttons are always available in protocol 1.
use serde::{Deserialize, Serialize};

/// One foreground entry and the finite set of events its controls may emit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeView {
    /// Explicit version of the semantic UI contract.
    pub protocol: ViewProtocol,
    /// Local entry name supplied to `views.open`.
    pub entry: String,
    /// Local bindings, independent of externally callable actions.
    #[serde(default)]
    pub bindings: Vec<String>,
    /// A local entry for files shared by the operating system. Never inferred from controls.
    #[serde(
        default,
        rename = "sharedFile",
        skip_serializing_if = "Option::is_none"
    )]
    pub shared_file: Option<String>,
    /// Additional components needed on each renderer.
    #[serde(default, skip_serializing_if = "ViewRequirements::is_empty")]
    pub components: ViewRequirements,
}

/// Currently supported native view protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub enum ViewProtocol {
    /// Bounded semantic trees with host-owned interactions.
    V1,
}

impl TryFrom<u16> for ViewProtocol {
    type Error = String;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            _ => Err(format!("unsupported native view protocol {value}")),
        }
    }
}

impl From<ViewProtocol> for u16 {
    fn from(value: ViewProtocol) -> Self {
        match value {
            ViewProtocol::V1 => 1,
        }
    }
}

/// Desktop receivers and mobile controllers can use different controls in the same package.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewRequirements {
    /// Extra components used when the host reports desktop.
    #[serde(default, skip_serializing_if = "ViewComponents::is_empty")]
    pub desktop: ViewComponents,
    /// Extra components used when the host reports mobile.
    #[serde(default, skip_serializing_if = "ViewComponents::is_empty")]
    pub mobile: ViewComponents,
}

impl ViewRequirements {
    const fn is_empty(&self) -> bool {
        self.desktop.is_empty() && self.mobile.is_empty()
    }
}

/// A renderer feature. Declaring a component never grants an operating-system capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ViewFeature {
    /// A responsive grid of buttons.
    Grid,
    /// A bounded single-line editor.
    EditText,
    /// A trusted file selection prompt.
    SelectFile,
    /// A multi-touch capture area.
    GestureSurface,
    /// A foreground request for one ordinary file from an explicit peer.
    RequestFile,
}

/// Canonical, duplicate-free set. A page keeps this value for all of its frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<ViewFeature>", into = "Vec<ViewFeature>")]
pub struct ViewComponents(u8);

impl ViewComponents {
    const FEATURES: [ViewFeature; 5] = [
        ViewFeature::Grid,
        ViewFeature::EditText,
        ViewFeature::SelectFile,
        ViewFeature::GestureSurface,
        ViewFeature::RequestFile,
    ];

    /// Whether the plugin declared this feature for the current role.
    #[must_use]
    pub const fn contains(self, feature: ViewFeature) -> bool {
        self.0 & (1 << feature as u8) != 0
    }

    const fn is_empty(&self) -> bool {
        self.0 == 0
    }
}

impl TryFrom<Vec<ViewFeature>> for ViewComponents {
    type Error = String;

    fn try_from(features: Vec<ViewFeature>) -> Result<Self, Self::Error> {
        let mut components = Self::default();
        for feature in features {
            if components.contains(feature) {
                return Err(format!("duplicate native view feature {feature:?}"));
            }
            components.0 |= 1 << feature as u8;
        }
        Ok(components)
    }
}

impl From<ViewComponents> for Vec<ViewFeature> {
    fn from(components: ViewComponents) -> Self {
        ViewComponents::FEATURES
            .into_iter()
            .filter(|&item| components.contains(item))
            .collect()
    }
}
