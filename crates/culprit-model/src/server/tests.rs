use crate::version_at_least;

#[test]
fn server_versions_compare_by_number() {
    assert!(!version_at_least("5.7.44", [8, 0, 18]));
    assert!(!version_at_least("8.0.17-log", [8, 0, 18]));
    assert!(version_at_least("8.0.18", [8, 0, 18]));
    assert!(version_at_least("8.4.3", [8, 0, 18]));
    assert!(version_at_least("10.5.29-MariaDB-ubu2004", [10, 5, 0]));
    assert!(!version_at_least("10.5.29-MariaDB-ubu2004", [10, 6, 0]));
    assert!(version_at_least("8.0", [8, 0, 0]));
    // Unknown builds are never refused for their age.
    assert!(version_at_least("", [8, 0, 18]));
    assert!(version_at_least("unknown", [8, 0, 18]));
}
