//! Controlled parser fixtures shared with provider integration tests.
use culprit_core::engines::ids;

use culprit_core::BuiltinPlanExt;
pub fn original_plan_hash(plan: &culprit_core::Plan) -> Option<String> {
    culprit_mssql_portable::plan::original_plan_hash(plan.portable(), plan.mssql_facts())
}

pub fn test_read_context(database: &str) -> culprit_core::telemetry::NativeReadContext {
    use culprit_core::telemetry::*;
    NativeReadContext {
        target: culprit_core::DatabaseIdentity {
            engine: ids::MSSQL,
            database: database.into(),
            location: culprit_core::DatabaseLocation::Server {
                host: "controlled-fixture.invalid".into(),
                port: 1433,
                instance: None,
            },
            incarnation: None,
        }
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-test"),
                native: NativeIdentity::new("instance"),
            }),
            epoch: Some("controlled-native-epoch".into()),
        },
        observed_from: "2026-11-14T12:00:00Z".into(),
        observed_until: "2026-11-14T12:00:01Z".into(),
        database_writable: None,
    }
}

pub fn test_source(
    dataset: culprit_core::telemetry::SnapshotDataset,
) -> culprit_core::telemetry::CollectionDescription {
    use culprit_core::telemetry::*;
    let read = test_read_context("app");
    CollectionDescription {
        target: read.target,
        partition: read.partition,
        source: "controlled-cache-source".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: read.observed_from,
            observed_until: read.observed_until,
            records: 1,
            sources: vec![StateSourceCoverage::observed("controlled-native".into(), 1, true)],
        }),
    }
}

pub mod deadlocks;
pub const SAMPLE_EVENTS_XEL: &[u8] = include_bytes!("plan_fixture/mssql-events.sample.xel");

mod hints;
