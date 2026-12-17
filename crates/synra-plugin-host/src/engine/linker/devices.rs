//! Convert public device metadata into the generated WIT types after the gate has run.
use crate::engine::wasmtime_backend::bindings::synra::plugin::types;
use synra_plugin_api::{DeviceKind, DevicePlatform, DeviceTarget};

impl From<DeviceTarget> for types::DeviceTarget {
    fn from(target: DeviceTarget) -> Self {
        let kind = match target.platform.kind() {
            DeviceKind::Desktop => types::DeviceKind::Desktop,
            DeviceKind::Mobile => types::DeviceKind::Mobile,
            DeviceKind::Headless => types::DeviceKind::Headless,
        };
        let platform = match target.platform {
            DevicePlatform::Desktop => types::DevicePlatform::Desktop,
            DevicePlatform::Windows => types::DevicePlatform::Windows,
            DevicePlatform::Macos => types::DevicePlatform::Macos,
            DevicePlatform::Linux => types::DevicePlatform::Linux,
            DevicePlatform::Mobile => types::DevicePlatform::Mobile,
            DevicePlatform::Android => types::DevicePlatform::Android,
            DevicePlatform::Ios => types::DevicePlatform::Ios,
            DevicePlatform::Headless => types::DevicePlatform::Headless,
        };
        Self {
            id: target.id,
            name: target.name,
            online: target.online,
            platform,
            kind,
        }
    }
}
