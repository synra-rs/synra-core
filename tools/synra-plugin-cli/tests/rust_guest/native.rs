//! Exercise the files emitted by the public CLI, including the real guest ABI.
use super::*;
use synra_plugin_api::view::{Component, ViewCall, ViewEffect};

#[test]
fn native_scaffold_installs_and_replays_cannot_increment_the_counter_twice() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path().join("demo");
    let (status, log) = run(Command::new(env!("CARGO_BIN_EXE_synra-plugin"))
        .args(["new", "@acme/demo", "--template", "native", "--dir"])
        .arg(&root));
    assert!(status.success(), "{log}");
    let sdk = isolated_sdk::copy(&root);
    let cargo = root.join("Cargo.toml");
    patch_sdk(&cargo, &std::fs::read_to_string(&cargo).unwrap(), &sdk);
    let (status, log) = build_guest(&root);
    assert!(status.success() && log.contains("native plugin"), "{log}");
    let dist = root.join("dist");
    assert!(!dist.join("ui.zip").exists());
    headless::check_signed_install(&dist);

    let mut plugins = set();
    let mut guest = spec(std::fs::read(dist.join("plugin.wasm")).unwrap(), false);
    guest.id = PluginId::parse("@acme/demo").unwrap();
    guest.policy = InstancePolicy::Stateful;
    // The fixture host reports no permissions, despite admission of the import.
    guest.grants.insert_str("device:list").unwrap();
    let id = guest.id.clone();
    plugins.load(guest).unwrap();
    let mut call = |event| {
        plugins
            .call(&id, &Work::View(event), CallBudget::unlimited(), 0)
            .unwrap()
    };
    let open = |id| ViewCall::Open {
        id,
        entry: "overview".into(),
        language: "en-GB".into(),
        dark: false,
    };
    check_page(call(open(1)), 0);
    let click = ViewCall::Interact {
        id: 1,
        node: 4,
        binding: "increment".into(),
        request: 1,
        input: synra_plugin_api::view::ViewInput::Press,
    };
    assert_eq!(
        call(click.clone()),
        CallOutcome::Effect(ViewEffect::Refresh)
    );
    assert!(matches!(call(click.clone()), CallOutcome::Failed { .. }));
    check_page(call(ViewCall::Read(1)), 1);
    check_page(call(ViewCall::Read(1)), 1);
    call(ViewCall::Close(1));
    check_page(call(open(2)), 0);
    assert!(matches!(call(click), CallOutcome::Failed { .. }));
    check_page(call(ViewCall::Read(2)), 0);
}

fn check_page(outcome: CallOutcome, count: u32) {
    let CallOutcome::View { root, nodes } = outcome else {
        panic!("unexpected {outcome:?}")
    };
    let tree = synra_plugin_ui::view::Tree { root, nodes }
        .validate(&["increment"])
        .unwrap();
    assert_eq!(
        tree.component(2),
        Some(&Component::Text("headless · Light · en-GB".into()))
    );
    assert_eq!(
        tree.component(3),
        Some(&Component::Status(format!("Count · {count}").into()))
    );
    assert_eq!(
        tree.component(5),
        Some(&Component::Status("Missing · device:list".into()))
    );
    assert!(tree.component(6).is_none());
}
