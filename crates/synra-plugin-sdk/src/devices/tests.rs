use super::*;
use crate::{DeviceKind, DevicePlatform};

#[test]
fn grants_do_not_imply_adapter_support() {
    let adapters = ["device:input".to_owned()];
    assert_eq!(
        Access::resolve(&adapters, "other", true),
        Access::Unsupported
    );
    assert_eq!(
        Access::resolve(&adapters, "device:input", false),
        Access::Denied
    );
    assert_eq!(
        Access::resolve(&adapters, "device:input", true),
        Access::Available
    );
}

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
    let mut picker = DevicePicker::default();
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
    let mut picker = DevicePicker::default();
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
    let mut picker = DevicePicker::default();
    let mut phone = peer(0, true);
    phone.kind = DeviceKind::Mobile;
    let mut devices = vec![phone];
    devices.extend((1..=7).map(|i| peer(i, true)));
    picker.update(devices);
    assert_eq!(picker.visible()[0].kind, DeviceKind::Mobile);
    assert!(picker.turn(false).is_err());
    assert!(picker.select(6).is_err());
    picker.turn(true).unwrap();
    assert_eq!(picker.visible().len(), 2);
    assert!(picker.turn(true).is_err());
    picker.select(0).unwrap();
    assert_eq!(picker.online().unwrap().id, "6");
    assert!(picker.update(vec![peer(1, true)]));
    assert!(!picker.can_turn(false));
    assert_eq!(picker.visible()[0].id, "1");
}

#[test]
fn labels_ignore_directional_controls_and_limit_unicode_characters() {
    assert_eq!(label(" \u{202e}设备\nA", 3), "设备");
    assert_eq!(label("\u{061c}\u{2067}", 4), "");
}
