//! Distinguish callable host imports from guest export groups.
use crate::host_surface::{EXPORTED_INTERFACES, HOST_INTERFACE, PACKAGE, PACKAGE_VERSION};

#[test]
fn the_package_is_what_the_contract_declares() {
    assert_eq!(PACKAGE, "synra:plugin");
    assert_eq!(PACKAGE_VERSION, "1.0.0");
    assert_eq!(HOST_INTERFACE, "host");
}

#[test]
fn the_host_and_the_plugin_exports_are_different_interfaces() {
    // A name in both would make the import check answer for an entry point the plugin implements rather than the
    // host provides.
    for exported in EXPORTED_INTERFACES {
        assert_ne!(
            *exported, HOST_INTERFACE,
            "{exported} is both imported and exported"
        );
    }
    for expected in ["lifecycle", "share", "actions", "views", "gestures"] {
        assert!(
            EXPORTED_INTERFACES.contains(&expected),
            "{expected} is not exported"
        );
    }
}
