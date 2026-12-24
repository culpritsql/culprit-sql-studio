use crate::resources::log_rates::ConfiguredLogRateLimits;
use culprit_model::Counter;
use culprit_protocol::canonical_time;

fn point() -> ConfiguredLogRateLimits {
    ConfiguredLogRateLimits {
        observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
        database_id: "7".into(),
        database_incarnation: "original-logical-guid".into(),
        workload_group_id: Some("12".into()),
        workload_group_bytes_per_second: Some(Counter::new(9_007_199_254_740_993)),
        resource_pool_bytes_per_second: Some(Counter::new(0)),
        instance_bytes_per_second: None,
    }
}

#[test]
fn exact_native_rates_keep_zero_null_and_distinct_scopes_without_approximation() {
    let original = point();
    assert!(original.is_valid());
    let restored: ConfiguredLogRateLimits = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
    let mut changed = original;
    changed.workload_group_bytes_per_second = Some(Counter::new(i64::MAX as u64 + 1));
    assert!(!changed.is_valid());
}
