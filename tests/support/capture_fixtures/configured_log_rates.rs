use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::Counter;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeIdentity,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    time::{SourceContinuity, canonical_time},
};
use culprit_mssql::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits};
use culprit_protocol::SourcePartition;

/// These are independent current configuration points, not historical utilization or a current limiter sample.
pub fn configured_log_rate_evidence_cases() -> Vec<(CollectionDescription, Vec<TelemetryRecord>)> {
    let point = ConfiguredLogRateLimits {
        observed_at: Some(canonical_time("2020-01-01T12:00:00Z").unwrap()),
        database_id: "7".into(),
        database_incarnation: "native-logical-database-guid".into(),
        workload_group_id: Some("12".into()),
        workload_group_bytes_per_second: Some(Counter::new(9_007_199_254_740_993)),
        resource_pool_bytes_per_second: Some(Counter::new(0)),
        instance_bytes_per_second: Some(Counter::new(9_223_372_036_854_775_807)),
    };
    let mut unknown = point.clone();
    unknown.workload_group_id = None;
    unknown.workload_group_bytes_per_second = None;
    unknown.resource_pool_bytes_per_second = None;
    unknown.instance_bytes_per_second = None;
    let mut mixed = point.clone();
    mixed.workload_group_bytes_per_second = Some(Counter::new(0));
    mixed.resource_pool_bytes_per_second = None;
    let mut clockless = mixed.clone();
    clockless.observed_at = None;
    [Some(point), Some(mixed), Some(unknown), None, Some(clockless)].into_iter().map(capture).collect()
}

fn capture(point: Option<ConfiguredLogRateLimits>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let mut records = point
        .map(|point| {
            TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
                CONFIGURED_LOG_RATES_SOURCE,
                point.key().unwrap(),
                crate::capture_fixtures::MssqlFact::ConfiguredLogRateLimits(Box::new(point)).into(),
            ))
        })
        .into_iter()
        .collect::<Vec<_>>();
    let configured = if records.is_empty() {
        StateSourceCoverage::unavailable(
            CONFIGURED_LOG_RATES_SOURCE.into(),
            culprit_model::ErrorCode::PermissionDenied,
            None,
        )
    } else {
        StateSourceCoverage::observed(CONFIGURED_LOG_RATES_SOURCE.into(), 1, false)
    };
    let unrelated = culprit_core::Observation::from_counters(
        "independent-native-counters",
        NativeCounterSet {
            identity: NativeIdentity::new("unrelated"),
            scope: culprit_model::MeasurementScope::Server,
            counters: vec![NativeCounterSample::gauge(
                "unrelated",
                0,
                CounterUnit::Count,
                culprit_model::MeasurementScope::Server,
                "native",
                "unrelated",
            )],
            properties: Default::default(),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    )
    .unwrap();
    records.push(TelemetryRecord::Operational(unrelated));
    let mut database = culprit_model::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "app",
        "fixture.invalid",
        1433,
        None,
    );
    database.incarnation = Some("native-logical-database-guid".into());
    let source = CollectionDescription {
        target: database.into(),
        partition: SourcePartition::Target,
        source: "operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: records.len() as u32,
            sources: vec![configured, StateSourceCoverage::collected("independent-native-counters".into(), 1)],
        }),
    };
    assert!(source.partition_is_consistent());
    (source, records)
}
