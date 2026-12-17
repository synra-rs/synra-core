//! Public pairing information for desktop and headless plugin hosts.

use parking_lot::Mutex;
use synra_capability::Capability;
use synra_plugin_api::{DevicePlatform, DeviceTarget};
use synra_plugin_host::host_calls::CallError;
use synra_protocol::{DeviceId, PluginId};
use synra_store::{SynraDb, sqlite::now_ms};

use crate::SharedHost;

/// Project authorized, unblocked peers. Without discovery all peers appear offline.
///
/// # Errors
/// Reports denied authority, an unreadable store or a corrupt device identifier.
pub fn device_targets(
    db: &Mutex<SynraDb>,
    host: Option<&SharedHost>,
    id: &PluginId,
) -> Result<Vec<DeviceTarget>, CallError> {
    let needed = Capability::parse("device:list")
        .map_err(|_| CallError::new(CallError::HOST_FAILED, "无法校验设备权限"))?;
    let rows = db
        .lock()
        .plugin_devices(id.as_str(), |grants| {
            grants.iter().any(|row| {
                row.granted
                    && Capability::parse(&row.capability).is_ok_and(|grant| grant.matches(&needed))
            })
        })
        .map_err(|_| read_error())?
        .ok_or_else(|| CallError::new(CallError::CAPABILITY_DENIED, "没有设备列表权限"))?;

    // A stored address cannot establish presence. Release SQLite before touching discovery.
    let mut targets = Vec::with_capacity(rows.len());
    let kernel = host.map(|host| host.lock());
    let now = now_ms();
    for row in rows {
        let Some(platform) = DevicePlatform::parse(&row.platform) else {
            continue;
        };
        let peer: DeviceId = row.device_id.parse().map_err(|_| read_error())?;
        targets.push(DeviceTarget::new(
            row.device_id,
            row.display_name,
            platform,
            kernel
                .as_ref()
                .is_some_and(|kernel| kernel.recent_address(peer, now).is_some()),
        ));
    }
    drop(kernel);
    Ok(targets)
}

fn read_error() -> CallError {
    CallError::new("storageFailed", "无法读取已配对设备")
}
