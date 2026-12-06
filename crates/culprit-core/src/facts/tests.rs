use std::collections::BTreeSet;

use super::{
    ClickhouseFact, EngineFact, IndexUsageScope, LoggedFailure, MssqlFact, MysqlFact, Observation, ObservationBody,
    OperationalCounter, PostgresFact, SequenceCapacity, SpaceUsage, SqliteFact, YugabyteFact,
};

#[test]
fn owner_batches_reopen_in_native_order_and_refuse_duplicate_or_foreign_rows() {
    use crate::evidence::test_support::native_failure_evidence_cases;
    use crate::telemetry::{CollectionTarget, TelemetryRecord};

    let rows = |records: &[TelemetryRecord]| {
        records
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(row) = record else { panic!("native failure fixture shape") };
                row.clone()
            })
            .collect::<Vec<_>>()
    };
    let cases = native_failure_evidence_cases();
    for (i, (source, records)) in cases.iter().enumerate() {
        let header = source.observation.snapshot().unwrap();
        let CollectionTarget::Shared(resource) = &source.target else { panic!("original owner fixture shape") };
        let qualify = |rows: &[crate::Observation]| {
            EngineFact::native_failures_from_observations(
                source.target.engine(),
                header.sources[0].source.clone(),
                header.observed_from.clone(),
                header.observed_until.clone(),
                Some(resource.clone()),
                rows,
            )
        };
        let original = rows(records);
        let mut reversed = original.clone();
        reversed.reverse();
        let live = qualify(&original).unwrap();
        let restored: EngineFact = serde_json::from_slice(&serde_json::to_vec(&live).unwrap()).unwrap();
        assert_eq!(qualify(&reversed).unwrap(), restored);

        reversed.push(original[0].clone());
        assert!(qualify(&reversed).is_err());
        assert!(qualify(&rows(&cases[(i + 1) % cases.len()].1)).is_err());
    }
}
use crate::operations::{ClusterHealth, FreezeAge, OperationalCounterKind, SqliteFileHealth};
use crate::telemetry::RecordedOperationalRead;
use crate::{FileKind, FileScope};

#[test]
fn observation_envelope_and_engine_facts_round_trip_with_distinct_wire_tags() {
    let roster = culprit_portable_roster::builtin_roster();
    let unavailable =
        || RecordedOperationalRead::Unavailable { reason: crate::message!("view.table_memory.sharing_withheld") };
    let samples = vec![
        Observation::database(
            "file_capacity",
            ObservationBody::Space(SpaceUsage {
                origin: None,
                parts: vec![],
                name: "PRIMARY".into(),
                name_token: None,
                kind: FileKind::Data,
                scope: FileScope::Database,
                total_bytes: 1024.0,
                used_bytes: 512.0,
                growth_enabled: Some(true),
                limit_bytes: None,
                reuse_wait: None,
            }),
        ),
        Observation::server(
            "archiver",
            ObservationBody::Counter(OperationalCounter {
                kind: OperationalCounterKind::ArchiveFailures,
                subject: "wal".into(),
                scope: FileScope::Server,
                count: 2.0,
                since: Some("2026-11-01T00:00:00Z".into()),
                last_event_at: None,
                before: None,
            }),
        ),
        Observation::sample(
            "sequence_capacity",
            "public.orders_id_seq",
            ObservationBody::Sequence(SequenceCapacity {
                name: "public.orders_id_seq".into(),
                table: Some("public.orders".into()),
                current: "42".into(),
                increment: "1".into(),
                minimum: "1".into(),
                maximum: "2147483647".into(),
                cycles: false,
                allocated: true,
            }),
        ),
        Observation::database(
            "query log",
            ObservationBody::LogFailure(LoggedFailure {
                query_id: "q1".into(),
                statement: "SELECT ?".into(),
                code: "23505".into(),
                count: 3.0,
                first_at: None,
                last_at: None,
            }),
        ),
        Observation::database("docdb-index-usage", ObservationBody::IndexUsageScope(IndexUsageScope::AllReadMembers)),
        Observation::database("posture", ObservationBody::Posture(Box::default())),
        Observation::database(
            "table-memory",
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TableMemory(unavailable()))),
        ),
        Observation::database(
            "multixacts",
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(FreezeAge {
                subject: "app".into(),
                age: 1000.0,
                freeze_max_age: Some(400_000_000.0),
            }))),
        ),
        Observation::server(
            "cluster_health",
            ObservationBody::Engine(EngineFact::Mysql(MysqlFact::ClusterHealth(ClusterHealth {
                ready: Some(true),
                connected: Some(true),
                primary_component: Some(true),
                local_state: Some("Synced".into()),
                flow_control_paused: Some(0.0),
            }))),
        ),
        Observation::database(
            "wal_file",
            ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(Box::new(SqliteFileHealth {
                wal_bytes: Some(4096.0),
                before: None,
            })))),
        ),
        Observation::server(
            "clickhouse",
            ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(
                crate::telemetry::ClickHouseObservation::NodePressure(crate::telemetry::ClickHouseNodePressure {
                    node: "ch-1".into(),
                    database: "analytics".into(),
                    metric: crate::telemetry::ClickHousePressureMetric::QuotaCpu,
                    first_minute: 1_764_460_800,
                    values: [0.1, 0.2, 0.3, 0.4, 0.5],
                }),
            )))),
        ),
        Observation::engine_sample(
            "ysql-terminated-queries",
            "yb-term-1",
            EngineFact::Yugabyte(YugabyteFact::Termination(Box::new(crate::telemetry::YsqlTerminationObservation {
                node: "yb-1".into(),
                database_oid: 16384,
                emitter_node: None,
                query_id: None,
                started_at: None,
                ended_at: "2026-11-30T00:00:00Z".into(),
                reason: crate::operations::TerminationReason::Sigkill,
                history_complete: true,
            }))),
        ),
    ];

    let mut engine_tags = BTreeSet::new();
    for sample in &samples {
        let value = serde_json::to_value(sample).unwrap();
        if let ObservationBody::Engine(_) = &sample.body {
            assert_eq!(value["body"]["kind"], "engine");
            let engine_tag = value["body"]["data"]["engine"].as_str().unwrap().to_owned();
            assert!(engine_tags.insert(engine_tag), "duplicate engine tag in test matrix");
        }
        let decoded: Observation = serde_json::from_value(value).unwrap();
        assert_eq!(&decoded, sample);
    }
    assert_eq!(engine_tags.len(), roster.engines().len());
}

#[test]
fn sqlite_file_health_keeps_its_current_wire_tag_and_cannot_be_a_publication_header() {
    use crate::telemetry::{SnapshotDataset, SourceObservation, StateSnapshotDescription};

    let wire = serde_json::json!({
        "engine": "sqlite",
        "fact": {
            "kind": "file-health",
            "data": {"wal_bytes": 0.0, "before": {"at": "2026-03-01T10:00:00Z", "count": 1024.0}}
        }
    });
    let fact: EngineFact = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&fact).unwrap(), wire);
    assert_eq!(fact.as_file_health().unwrap().wal_bytes, Some(0.0));
    assert_eq!(fact.singleton_envelope(), Some(("wal_file", crate::MeasurementScope::Database)));
    assert!(!fact.is_valid_sample());
    let source = SourceObservation::Snapshot {
        snapshot: StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2026-03-01T10:00:00Z".into(),
            observed_until: "2026-03-01T10:00:00Z".into(),
            records: 0,
            sources: vec![culprit_model::StateSourceCoverage::collected("sqlite-file-metadata".into(), 0)],
        },
        header: None,
        scope: None,
    };
    assert!(fact.project_observation(&source).is_err());
}

#[test]
fn postgres_question_tags_round_trip_and_claim_their_native_owner() {
    let wires = [
        (
            serde_json::json!({"engine": "postgres", "fact": {
                "kind": "source-question", "data": "transaction-metadata"
            }}),
            crate::telemetry::SourceReadQuestion::Postgres(crate::telemetry::PostgresQuestion::TransactionMetadata),
        ),
        (
            serde_json::json!({"engine": "postgres", "fact": {
                "kind": "readable-secondary-recovery-scope"
            }}),
            crate::telemetry::SourceReadQuestion::ReadableSecondaryRecovery,
        ),
    ];
    let allowed = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::YUGABYTE]).unwrap();
    for (wire, question) in wires {
        let decoded: EngineFact = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(decoded.captured_question(), Some(question));
        assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
        assert!(allowed.admit_value(&decoded).is_ok());
        assert!(excluded.admit_value(&decoded).is_err());
    }
}

#[test]
fn mysql_owner_reopens_the_saved_event_scope_and_refuses_it_under_a_foreign_roster() {
    let wire = serde_json::json!({
        "engine": "mysql",
        "fact": {
            "kind": "mysql-events-scope",
            "data": {"metadata": {
                "scheduler_setting": null,
                "scheduler_observed_at": "2026-03-01T10:00:00Z",
                "database_event_visibility": false,
                "layout": "available",
                "session_time_zone": null,
                "database_writable": true
            }}
        }
    });
    let decoded: EngineFact = serde_json::from_value(wire.clone()).unwrap();
    assert!(decoded.is_jobs_scope());
    assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    let allowed = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MYSQL]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    assert!(allowed.admit_value(&decoded).is_ok());
    assert!(excluded.admit_value(&decoded).is_err());
}

#[test]
fn the_knowledge_catalogue_preserves_sql_server_question_tags_and_owner_refusals() {
    let wire = serde_json::json!({
        "engine": "mssql",
        "fact": {"kind": "source-question", "data": "worker-starvation"}
    });
    let decoded: EngineFact = serde_json::from_value(wire.clone()).unwrap();
    let allowed = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
    assert_eq!(
        decoded.captured_question(),
        Some(crate::telemetry::SourceReadQuestion::Mssql(crate::telemetry::MssqlQuestion::WorkerStarvation))
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    assert!(allowed.admit_value(&decoded).is_ok());
    assert!(excluded.admit_value(&decoded).is_err());
}
