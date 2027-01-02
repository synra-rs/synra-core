use super::*;

// ── Effective capabilities ────────────────────────────────────────────────────────────────────

#[test]
fn a_grant_outside_the_manifest_is_refused() {
    // The user's consent was obtained for a different set than the one being used.
    let wanted = set(&["log:debug"]);
    let granted = set(&["log:debug", "network:fetch:api.github.com"]);
    let imports = ImportSet::new();

    assert!(matches!(
        verify_effective_caps(&wanted, &granted, &imports),
        Err(VerifyError::GrantNotRequested { .. })
    ));
}

#[test]
fn an_import_with_no_grant_is_refused() {
    // The plugin would call a host function with no authorisation behind it, and the gate would
    // deny it on every call. Refusing at load reports it once, where it can be explained.
    let wanted = set(&["log:debug", "network:fetch:api.github.com"]);
    let granted = set(&["log:debug"]);
    let imports = ImportSet::from_interfaces(["host:log", "host:network"]);

    match verify_effective_caps(&wanted, &granted, &imports) {
        Err(VerifyError::UncoveredImport { interface }) => assert_eq!(interface, "host:network"),
        other => panic!("expected an uncovered import, got {other:?}"),
    }
}

#[test]
fn a_covering_grant_makes_an_import_acceptable() {
    let wanted = set(&["log:debug", "network:fetch:api.github.com"]);
    let granted = set(&["log:debug", "network:fetch:api.github.com"]);
    let imports = ImportSet::from_interfaces(["host:log", "host:network"]);

    let effective = verify_effective_caps(&wanted, &granted, &imports).expect("reconciles");
    assert!(effective.is_loadable());
    assert!(effective.granted.contains(&cap("log:debug")));
    assert!(
        effective
            .granted
            .contains(&cap("network:fetch:api.github.com"))
    );
    assert!(effective.uncovered.is_empty());
}

#[test]
fn a_grant_the_module_cannot_use_is_a_warning_not_an_error() {
    // Not dangerous — an unimported function cannot be called — but the consent prompt showed the
    // user something the plugin cannot use, which is worth reporting.
    let wanted = set(&["log:debug", "platform:open-url"]);
    let granted = set(&["log:debug", "platform:open-url"]);
    let imports = ImportSet::from_interfaces(["host:log"]);

    let effective = verify_effective_caps(&wanted, &granted, &imports).expect("reconciles");
    assert!(effective.is_loadable());
    assert_eq!(effective.unused.len(), 1);
    assert_eq!(effective.unused[0].to_string(), "platform:open-url");
}

#[test]
fn the_effective_set_is_the_intersection() {
    // Asked for three, granted two, imported one. The plugin holds what was both asked for and
    // granted.
    let wanted = set(&["log:debug", "log:info", "device:list"]);
    let granted = set(&["log:debug", "device:list"]);
    let imports = ImportSet::from_interfaces(["host:log", "host:device"]);

    let effective = verify_effective_caps(&wanted, &granted, &imports).expect("reconciles");
    assert_eq!(effective.granted.len(), 2);
    assert!(effective.granted.contains(&cap("log:debug")));
    assert!(
        !effective.granted.contains(&cap("log:info")),
        "never granted"
    );
    assert!(effective.granted.contains(&cap("device:list")));
}

#[test]
fn every_domain_has_an_interface() {
    // A domain without an interface could never be covered by an import, so every plugin using it
    // would be refused at load.
    let mut names = std::collections::HashSet::new();
    for domain in Domain::ALL {
        let interface = interface_for_domain(*domain);
        assert!(interface.starts_with("host:"), "{domain} -> {interface}");
        assert!(
            names.insert(interface),
            "{domain} shares an interface with another domain"
        );
    }
}

#[test]
fn an_import_set_reports_what_was_imported() {
    let imports = ImportSet::from_interfaces(["host:log", "host:network", "host:log"]);
    assert_eq!(imports.len(), 2, "duplicates collapse");
    assert!(imports.contains("host:log"));
    assert!(imports.contains("host:network"));
    assert!(!imports.contains("host:fs"));
    assert!(!imports.is_empty());

    assert!(ImportSet::new().is_empty());
}
