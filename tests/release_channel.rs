use langate::updates::{installed_notes, newer_stable};

#[test]
fn installed_history_lists_the_available_releases_through_the_installed_version() {
    let notes = installed_notes("0.3.5");
    let versions: Vec<_> = notes.lines().filter_map(|line| line.strip_prefix("# ")).collect();
    assert_eq!(versions.first(), Some(&"0.3.5"));
    assert_eq!(versions.last(), Some(&"0.1.0"));
    assert!(versions.contains(&"0.3.4"));
    assert!(!versions.contains(&"0.3.6"));
}

#[test]
fn only_offers_newer_stable_windows_versions() {
    assert!(newer_stable("0.1.2", "v0.1.10"));
    for tag in [
        "v0.1.2",
        "v0.1.1",
        "v0.2.0-beta.1",
        "../setup",
        "v0.1.02",
        "v70000.0.0",
    ] {
        assert!(!newer_stable("0.1.2", tag), "{tag}");
    }
}
