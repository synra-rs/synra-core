use super::*;

#[test]
fn every_command_is_host_only() {
    CommandRegistry::verify().unwrap();
    assert!(CommandRegistry::plugin_allow_list().is_empty());
    for command in COMMANDS {
        assert!(command.callable_by(Interface::Host), "{}", command.name);
        assert!(!command.callable_by(Interface::Plugin), "{}", command.name);
    }
}

#[test]
fn webview_commands_are_absent_even_for_the_host() {
    for name in ["plugin_ui_rpc", "plugin_ui_ready", "plugin_ui_open"] {
        assert!(CommandRegistry::find(name).is_none(), "{name}");
    }
}

#[test]
fn an_interface_always_allows_itself() {
    assert!(Interface::Host.allows(Interface::Host));
    assert!(Interface::Plugin.allows(Interface::Plugin));
}

#[test]
fn no_destructive_command_is_in_the_plugin_allow_list() {
    // An explicit assertion over the dangerous ones rather than a general rule, because the list is short and
    // a reader should be able to see which names are deliberately excluded.
    let dangerous = [
        "plugins_uninstall",
        "plugins_install",
        "identity_set_display_name",
        "devices_forget",
        "devices_pair",
        "devices_pairing_respond",
        "devices_pairing_cancel",
        "devices_pairing_snapshot",
        "config_set",
        "diag_export",
    ];
    let allowed = CommandRegistry::plugin_allow_list();
    for name in dangerous {
        assert!(
            !allowed.contains(&name),
            "{name} is reachable from a plugin"
        );
    }
}
