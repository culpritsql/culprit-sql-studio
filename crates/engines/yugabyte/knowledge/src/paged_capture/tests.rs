use super::*;
use crate::plan_capture::decode_retained_plan;
use culprit_protocol::text_query::Row;
const NODE: &str = "0123456789abcdef0123456789abcdef";
const DATABASE: u32 = 16384;
const BUDGET: usize = 512;

fn plan_row(bytes: Option<&str>, text: Option<&str>) -> Row {
    Row::from_fields(
        [
            ("queryid", Some("-42")),
            ("userid", Some("10")),
            ("dbid", Some("16384")),
            ("planid", Some("11")),
            ("calls", Some("9")),
            ("mean_ms", Some("2.0")),
            ("max_ms", Some("5")),
            ("first_used", Some("2026-01-02T03:04:05Z")),
            ("last_used", Some("2026-01-02T03:04:06Z")),
            ("plan_bytes", bytes),
            ("plan", text),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.map(str::to_owned))),
    )
}

#[test]
fn the_plan_cache_projection_requires_consistent_presence_and_native_byte_limits() {
    let decode = |length, text| decode_retained_plan(&plan_row(length, text), NODE, DATABASE, BUDGET);
    assert!(matches!(decode(Some("2"), Some("{}")).unwrap().body, PlanBody::Observed(_)));
    assert!(matches!(decode(Some("513"), None).unwrap().body, PlanBody::Unavailable(PayloadUnavailable::Oversized)));
    assert!(matches!(decode(None, None).unwrap().body, PlanBody::Unavailable(PayloadUnavailable::Missing)));
    assert!(decode(Some("513"), Some("{}")).is_err());
    assert!(decode(None, Some("{}")).is_err());
    assert!(decode(Some("2"), None).is_err());
    assert!(decode(Some("512"), Some(&"x".repeat(BUDGET + 1))).is_err());
}

#[test]
fn plan_cache_identity_requires_the_same_qualified_node_as_a_statement_read() {
    let row = plan_row(None, None);
    assert!(decode_retained_plan(&row, NODE, DATABASE, BUDGET).is_ok());
    assert!(decode_retained_plan(&row, "", DATABASE, BUDGET).is_err());
    assert!(decode_retained_plan(&row, "00000000000000000000000000000000", DATABASE, BUDGET).is_err());
    assert!(decode_retained_plan(&row, NODE, DATABASE + 1, BUDGET).is_err());
}
