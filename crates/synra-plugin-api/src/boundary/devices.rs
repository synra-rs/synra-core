//! Public pairing information only. The transport owns addresses and credentials.

use serde::{Deserialize, Serialize};

/// Broad host class used by device pickers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    /// A desktop computer.
    Desktop,
    /// A phone or tablet.
    Mobile,
    /// A host without an interactive display.
    Headless,
}

/// Platform information actually available from a pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DevicePlatform {
    /// The peer only advertised a desktop class.
    Desktop,
    /// Windows.
    Windows,
    /// macOS.
    Macos,
    /// Linux.
    Linux,
    /// The peer only advertised a mobile class.
    Mobile,
    /// Android.
    Android,
    /// iOS.
    Ios,
    /// A service without a local display.
    Headless,
}

impl DevicePlatform {
    /// Accept only public platform labels. Unknown values never reveal internal metadata.
    #[must_use]
    pub fn parse(label: &str) -> Option<Self> {
        Some(match label {
            "desktop" => Self::Desktop,
            "windows" => Self::Windows,
            "macos" => Self::Macos,
            "linux" => Self::Linux,
            "mobile" => Self::Mobile,
            "android" => Self::Android,
            "ios" => Self::Ios,
            "headless" => Self::Headless,
            _ => return None,
        })
    }

    /// Derive the class from the platform so a device cannot report conflicting values.
    #[must_use]
    pub const fn kind(self) -> DeviceKind {
        match self {
            Self::Desktop | Self::Windows | Self::Macos | Self::Linux => DeviceKind::Desktop,
            Self::Mobile | Self::Android | Self::Ios => DeviceKind::Mobile,
            Self::Headless => DeviceKind::Headless,
        }
    }
}

/// One paired, unblocked peer. This projection never includes network endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct DeviceTarget {
    /// Stable device identifier.
    pub id: String,
    /// Display label chosen by the user or peer.
    pub name: String,
    /// Reported platform, including generic classes.
    pub platform: DevicePlatform,
    /// Whether discovery currently has a fresh route. Sending revalidates the route.
    pub online: bool,
}

impl DeviceTarget {
    /// Construct a target without inferring presence from a stored pairing.
    #[must_use]
    pub const fn new(id: String, name: String, platform: DevicePlatform, online: bool) -> Self {
        Self {
            id,
            name,
            platform,
            online,
        }
    }
}
