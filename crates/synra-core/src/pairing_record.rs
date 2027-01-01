//! 写下「认识这台设备了」。
//!
//! # 为什么单独一个文件
//!
//! 因为配对的两侧都要写这一行，而两侧写的**必须是同一个形状**：接收方从 `PairRequest` 拿到的字段，
//! 和发起方从自己发出的 `PairRequest` 拿到的字段，本来就是同一组。写两份实现的结果是迟早有一份少一个字段——
//! 而这种差异只会在用户某天发现「这台设备在我这里没有名字」时才暴露。
//!
//! # 为什么能力位是空的
//!
//! 因为配对请求里没有 `Hello` 协商出来的交集。假装有一份能力列表，比留空更糟：前者会让下一次同步
//! 按一个从未存在过的共识去做决定。

use std::path::Path;

use synra_protocol::ids::DeviceId;
use synra_protocol::session::PlatformKind;

/// 记录一台已配对的设备。
///
/// 只有成功写入新关系才返回 `true`。迟到的响应不能覆盖新配对或屏蔽决定。
#[must_use]
pub fn record_paired(
    data_dir: &Path,
    device_id: DeviceId,
    display_name: &str,
    platform: PlatformKind,
    address: Option<String>,
    now_ms: i64,
) -> bool {
    persist(
        data_dir,
        device_id,
        display_name,
        platform,
        address,
        now_ms,
        None,
    )
}

pub(crate) fn persist(
    data_dir: &Path,
    device_id: DeviceId,
    display_name: &str,
    platform: PlatformKind,
    address: Option<String>,
    now_ms: i64,
    keys: Option<&[u8; 64]>,
) -> bool {
    let Ok(db) = synra_store::SynraDb::open(&data_dir.join(synra_store::DB_FILE_NAME)) else {
        return false;
    };
    let record = record(device_id, display_name, platform, address, now_ms);
    db.insert_channel_pair(&record, keys).unwrap_or(false)
}

pub(crate) fn record(
    device_id: DeviceId,
    display_name: &str,
    platform: PlatformKind,
    address: Option<String>,
    now_ms: i64,
) -> synra_store::Paired {
    let platform = match platform {
        PlatformKind::Android => "android",
        PlatformKind::Ios => "ios",
        _ => "desktop",
    };
    synra_store::Paired {
        device_id: device_id.to_string(),
        display_name: display_name.to_owned(),
        platform: platform.to_owned(),
        features: "[]".to_owned(),
        address,
        paired_at_ms: now_ms,
    }
}
