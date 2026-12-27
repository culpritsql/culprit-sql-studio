//! Structural assertions shared by the CLI and its agent-facing output tests.
#[path = "../../../tests/support/disclosure_both_sides.rs"]
pub(crate) mod disclosure_both_sides;
#[path = "../../../tests/support/disclosure.rs"]
pub(crate) mod disclosure_probe;
#[path = "../../../tests/support/disclosure_scan.rs"]
pub(crate) mod disclosure_scan;
#[path = "../../../tests/support/disclosure_snapshot.rs"]
pub(crate) mod disclosure_snapshot;
#[path = "../../../tests/support/foreign_plan.rs"]
pub(crate) mod foreign_plan;
#[path = "../../../tests/support/hidden_value.rs"]
pub(crate) mod hidden_value;
#[path = "../../../tests/support/shared_copy.rs"]
pub(crate) mod shared_copy;

pub(crate) fn assert_no_json_keys(value: &serde_json::Value, forbidden: &[&str]) {
    match value {
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                assert!(!forbidden.contains(&key.as_str()), "private receipt field {key}");
                assert_no_json_keys(value, forbidden);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_json_keys(item, forbidden);
            }
        }
        _ => {}
    }
}
