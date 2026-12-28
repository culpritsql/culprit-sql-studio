//! One exact original population, shared by SDK and both physical warehouse codecs.
use super::{
    CollectionDescription, MeasurementScope, ResetMarker, SnapshotDataset, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_core::telemetry::NativeDataset;
pub use culprit_core::telemetry::fixture::cases::DatabasePerformanceCounterCase;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{NativeCounterSample, NativeCounterSet},
    plan::digest,
    runtime_measurement::MeasurementValue,
    time::SourceContinuity,
};
use culprit_mssql::resources::performance::{DATABASE_PERFORMANCE_COUNTER_PROFILE, DATABASE_PERFORMANCE_NAME_PROPERTY};
use culprit_mssql::resources::performance::{
    PERFORMANCE_COUNTER_CLOCK_PROPERTY, PERFORMANCE_COUNTER_PROFILE_PROPERTY, PERFORMANCE_COUNTER_ROWS_PROPERTY,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourcePartition;

pub fn database_performance_counter_evidence(
    case: DatabasePerformanceCounterCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let native = NativeIdentity::new("7")
        .qualified("kind", "sql-server-local-database-recovery-epoch")
        .qualified("database_created_without_offset", "2019-01-01T00:00:00.0000000")
        .qualified("database_guid", "private-database-guid-canary")
        .qualified("recovery_fork_guid", "private-fork-guid-canary")
        .qualified("database_file_guid", "private-file-guid-canary")
        .qualified("instance_epoch", "private-process-canary");
    let mut records = vec![];
    if case != DatabasePerformanceCounterCase::Denied {
        let profile = &culprit_mssql::resources::performance::PROFILE;
        let mut counters = vec![];
        for (index, field) in profile.database_fields().enumerate() {
            if case == DatabasePerformanceCounterCase::Partial && index == 2 {
                continue;
            }
            let native_type =
                if case == DatabasePerformanceCounterCase::UnknownNativeType && index == 0 { 42 } else { 272_696_576 };
            let (nature, unit) = field.meaning(native_type);
            let object = format!("SQLServer:{}", field.object_family.unwrap());
            let descriptor = (&object, field.native_name, Some("shop"));
            counters.push(NativeCounterSample {
                key: digest(&serde_json::to_vec(&descriptor).unwrap()),
                value: MeasurementValue::count(if index == 0 { 9_007_199_254_740_993 } else { 0 }),
                unit,
                nature,
                scope: MeasurementScope::Database,
                reset: ResetMarker::Unknown,
                native_object: object,
                native_name: field.native_name.into(),
                native_instance: Some("shop".into()),
                native_type: Some(native_type.to_string()),
            });
        }
        let set = NativeCounterSet {
            identity: native.clone(),
            scope: MeasurementScope::Database,
            properties: std::collections::BTreeMap::from([
                (PERFORMANCE_COUNTER_PROFILE_PROPERTY.into(), DATABASE_PERFORMANCE_COUNTER_PROFILE.into()),
                (PERFORMANCE_COUNTER_CLOCK_PROPERTY.into(), "2020-01-01T12:00:00.500000000Z".into()),
                (PERFORMANCE_COUNTER_ROWS_PROPERTY.into(), counters.len().to_string()),
                (DATABASE_PERFORMANCE_NAME_PROPERTY.into(), "shop".into()),
                ("catalog_visibility".into(), "complete".into()),
                ("catalog_name_matches".into(), "1".into()),
            ]),
            counters,
            ratios: vec![],
            ratio_gaps: vec![],
        };
        profile.validate(&set).unwrap();
        records.push(TelemetryRecord::Operational(
            culprit_core::Observation::from_counters(
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                set,
            )
            .unwrap(),
        ));
    }
    let count = records.len() as u32;
    let source = CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "shop",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-machine-canary"),
                native: NativeIdentity::new("private-member-canary"),
            }),
            epoch: Some(native.key().unwrap()),
        },
        source: "database-performance-counter-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)),
                observed_from: "2020-01-01T12:00:00.000000000Z".into(),
                observed_until: "2020-01-01T12:00:01.000000000Z".into(),
                records: count,
                sources: vec![if case == DatabasePerformanceCounterCase::Denied {
                    StateSourceCoverage::unavailable(
                        culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id.into(),
                        culprit_model::ErrorCode::PermissionDenied,
                        None,
                    )
                } else {
                    StateSourceCoverage::observed(
                        culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id.into(),
                        count,
                        case != DatabasePerformanceCounterCase::Partial,
                    )
                }],
            },
            crate::capture_fixtures::MssqlFact::DatabasePerformanceCountersScope {
                native_database: Box::new(native),
                database_writable: true,
            },
        ),
    };
    assert!(source.partition_is_consistent());
    (source, records)
}
