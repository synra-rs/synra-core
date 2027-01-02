use super::*;
use rstest::rstest;

#[rstest]
#[case("1.0.1", UpdatePolicy::AutoMinor)]
#[case("1.2.0", UpdatePolicy::AutoMinor)]
#[case("2.0.0", UpdatePolicy::AutoAll)]
fn an_admitted_update_installs_the_verified_bytes_even_if_the_source_changes(
    #[case] version: &str,
    #[case] policy: UpdatePolicy,
) {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source(version, 7, "@acme", false);
    let check = fixture.save_check(version);
    let prepared = fixture.prepare(policy).expect("admitted");
    assert_eq!(prepared.plugin_id(), "@acme/hello");
    assert_eq!(prepared.version(), version);
    fixture.source("9.0.0", 9, "@other", true);
    prepared
        .install(&mut fixture.db, &check, 4)
        .expect("update");
    assert_eq!(fixture.version(), version);
    let text = std::fs::read_to_string(fixture.root.join("plugins/acme+hello/manifest.json"))
        .expect("installed bytes");
    assert_eq!(
        Manifest::from_json(&text).expect("manifest").version,
        version
    );
}

#[rstest]
#[case("2.0.0", 7, "@acme", false, UpdatePolicy::AutoMinor)]
#[case("1.0.1", 7, "@acme", false, UpdatePolicy::NotifyOnly)]
#[case("0.9.0", 7, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.0.0", 7, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.0.0+build.9", 7, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.0.1-01", 7, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.1.0-rc.1", 7, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.1.0", 9, "@acme", false, UpdatePolicy::AutoAll)]
#[case("1.1.0", 7, "@other", false, UpdatePolicy::AutoAll)]
#[case("1.1.0", 7, "@acme", true, UpdatePolicy::AutoAll)]
fn blocked_updates_leave_the_installed_copy_untouched(
    #[case] version: &str,
    #[case] seed: u8,
    #[case] publisher: &str,
    #[case] added: bool,
    #[case] policy: UpdatePolicy,
) {
    let mut fixture = Fixture::new();
    fixture.install();
    fixture.source(version, seed, publisher, added);
    assert!(fixture.prepare(policy).is_err());
    assert_eq!(fixture.version(), "1.0.0");
}
