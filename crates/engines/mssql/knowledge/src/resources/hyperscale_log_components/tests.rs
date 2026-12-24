use crate::resources::hyperscale_log_components::HyperscaleLogComponent;
use culprit_model::Counter;

fn point() -> HyperscaleLogComponent {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap()
}

#[test]
fn exact_native_values_and_independent_offset_free_report_clock_survive_roundtrip() {
    let original = point();
    assert!(original.is_valid());
    let restored: HyperscaleLogComponent = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    let mut changed = point();
    changed.catchup_distance_bytes = Counter::new(i64::MAX as u64 + 1);
    assert!(!changed.is_valid());
    changed = point();
    changed.last_reported_time_without_offset = Some("2026-11-18T12:00:00.003Z".into());
    assert!(!changed.is_valid());
    changed.last_reported_time_without_offset = None;
    changed.replica_id = None;
    changed.file_id = Some("1".into());
    changed.role = 255;
    changed.role_desc = None;
    assert!(changed.is_valid());
}
