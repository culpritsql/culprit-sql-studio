use crate::{
    operations::current::points::CurrentPoint,
    resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits},
};
use culprit_model::{
    Counter, DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
};
use culprit_protocol::{NativeReadContext, SourcePartition, canonical_time};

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

/// Each server has limits of its own. A read that says when a server started, and not which one it was, never has everything
/// that somebody can know about them.
#[test]
fn the_limits_are_complete_only_if_somebody_can_say_whose_they_are() {
    let accepts = |partition: SourcePartition, complete| {
        let context = NativeReadContext {
            target: DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 1433, None).into(),
            partition,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            database_writable: Some(false),
        };
        let coverage = StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, complete);
        ConfiguredLogRateLimits::accepts_coverage(Some(&context), &coverage)
    };
    let server = |epoch: Option<&str>| {
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("shop"),
            native: NativeIdentity::new("replica"),
        };
        SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(str::to_owned) }
    };
    for complete in [true, false] {
        assert!(accepts(server(Some("started")), complete), "{complete}");
        assert!(accepts(server(None), complete), "it only hides when it started: {complete}");
    }
    let nameless = || SourcePartition::InstanceLocal { member: None, epoch: Some("started".into()) };
    assert!(accepts(nameless(), false));
    assert!(!accepts(nameless(), true));
}
