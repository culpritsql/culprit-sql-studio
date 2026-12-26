use culprit_protocol::source_observation::ReadScope;
use std::collections::BTreeSet;

use super::{
    EngineFact, IndexUsageScope, MssqlFact, MysqlFact, ObservationBody, OperationalCounter, PostgresFact,
    SequenceCapacity, SpaceUsage,
};
use culprit_clickhouse_knowledge::evidence::ClickhouseFact;
use culprit_sqlite_knowledge::evidence::SqliteFact;
use culprit_yugabyte_knowledge::evidence::YugabyteFact;

use crate::Observation;
use crate::telemetry::RecordedOperationalRead;
use culprit_model::resources::OperationalCounterKind;
use culprit_model::workload::LoggedFailure;
use culprit_model::{FileKind, MeasurementScope, resources::FileScope};
use culprit_mysql_knowledge::galera::ClusterHealth;
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_sqlite_knowledge::file::SqliteFileHealth;

mod answers;

#[test]
fn observation_envelope_and_engine_facts_round_trip_with_distinct_wire_tags() {
    let roster = culprit_portable_roster::builtin_roster();
    let unavailable =
        || RecordedOperationalRead::Unavailable { reason: culprit_model::message!("view.table_memory.invalid") };
    let samples = vec![
        Observation::database(
            "file_capacity",
            ObservationBody::Space(SpaceUsage {
                origin: None,
                parts: vec![],
                name: "PRIMARY".into(),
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
                ..Default::default()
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
                culprit_clickhouse_knowledge::evidence::ClickHouseObservation::NodePressure(
                    culprit_clickhouse_knowledge::evidence::ClickHouseNodePressure {
                        node: "ch-1".into(),
                        database: "analytics".into(),
                        metric: culprit_clickhouse_knowledge::evidence::ClickHousePressureMetric::QuotaCpu,
                        first_minute: 1_764_460_800,
                        values: [0.1, 0.2, 0.3, 0.4, 0.5],
                    },
                ),
            )))),
        ),
        Observation::engine_sample(
            "ysql-terminated-queries",
            "yb-term-1",
            EngineFact::Yugabyte(YugabyteFact::Termination(Box::new(
                culprit_yugabyte_knowledge::evidence::YsqlTerminationObservation {
                    node: "yb-1".into(),
                    database_oid: 16384,
                    emitter_node: None,
                    query_id: None,
                    started_at: None,
                    ended_at: "2026-11-30T00:00:00Z".into(),
                    reason: culprit_yugabyte_portable::reports::TerminationReason::Sigkill,
                    history_complete: true,
                },
            ))),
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
fn replacing_a_snapshot_entry_collapses_duplicates_without_touching_other_observations() {
    use super::sqlite::{file_health, set_file_health};

    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    set_file_health(&mut snapshot, None).unwrap();
    let unrelated = snapshot.observations.clone();
    let health = |bytes| SqliteFileHealth { wal_bytes: Some(bytes), before: None };

    set_file_health(&mut snapshot, Some(health(256.0))).unwrap();
    let first = snapshot.observations.last().unwrap().clone();
    assert_eq!(first.source.as_str(), "wal_file");
    assert_eq!(first.scope, MeasurementScope::Database);
    assert!(snapshot.checked_pair().is_ok());
    snapshot.observations.push(first);
    assert!(snapshot.checked_pair().is_err());
    assert!(file_health(&snapshot).is_none());
    assert!(super::sqlite::file_health_mut(&mut snapshot).is_none());

    set_file_health(&mut snapshot, Some(health(512.0))).unwrap();
    assert_eq!(file_health(&snapshot), Some(&health(512.0)));
    assert_eq!(snapshot.observations.len(), unrelated.len() + 1);
    set_file_health(&mut snapshot, None).unwrap();
    assert_eq!(snapshot.observations, unrelated);
}

#[test]
fn shared_snapshot_fields_do_not_borrow_ambiguous_or_relabelled_posture() {
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
    snapshot.set_posture(Some(Box::default()));
    assert!(snapshot.checked_pair().is_ok());
    let original = snapshot.observations.last().unwrap().clone();
    for change in [
        (|row: &mut Observation| row.source = "unrelated".into()) as fn(&mut Observation),
        |row| row.key = "keyed".to_owned(),
        |row| row.scope = MeasurementScope::Server,
        |row| row.identity = Some(culprit_model::NativeIdentity::new("other-acquisition")),
        |row| {
            row.coverage = Some(culprit_model::SourceOutcome {
                source: culprit_model::SourceId::parse(culprit_model::posture::POSTURE_SOURCE).unwrap(),
                state: culprit_model::SourceState::Collected,
                reason: None,
            })
        },
    ] {
        let mut invalid = snapshot.clone();
        change(invalid.observations.last_mut().unwrap());
        assert!(invalid.checked_pair().is_err());
        assert!(crate::ResolvedSnapshot::check_structure(&invalid).is_err());
        assert!(serde_json::from_slice::<crate::SnapshotDraft>(&serde_json::to_vec(&invalid).unwrap()).is_err());
        assert!(invalid.posture().is_none());
        assert!(invalid.posture_mut().is_none());
        let before = invalid.observations.clone();
        assert!(invalid.posture_or_insert_default().is_err());
        assert_eq!(invalid.observations, before);
    }
    snapshot.observations.push(original);
    assert!(snapshot.checked_pair().is_err());
    assert!(snapshot.posture().is_none());
    assert!(snapshot.posture_mut().is_none());
    snapshot.set_posture(Some(Box::default()));
    assert!(snapshot.checked_pair().is_ok());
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
    assert_eq!(fact.singleton_envelope(), Some(("wal_file", culprit_model::MeasurementScope::Database)));
    assert!(fact.sample_payload().is_none());
    assert!(!Observation::engine_sample("wal_file", "health", fact.clone()).is_valid_sample());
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
            crate::telemetry::SourceReadQuestion::Postgres(
                culprit_postgres_portable::capture::PostgresQuestion::TransactionMetadata,
            ),
        ),
        (
            serde_json::json!({"engine": "postgres", "fact": {
                "kind": "readable-secondary-recovery-scope"
            }}),
            crate::telemetry::SourceReadQuestion::ReadableSecondaryRecovery,
        ),
    ];
    let allowed = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
    for (wire, question) in wires {
        let decoded: EngineFact = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(decoded.question_for(culprit_portable_roster::engine_ids::POSTGRES), Some(question));
        assert_eq!(decoded.question_for(culprit_portable_roster::engine_ids::YUGABYTE), None);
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
    let allowed = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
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
    let allowed = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    assert!(decoded.question_for(culprit_portable_roster::engine_ids::POSTGRES).is_none());
    assert_eq!(
        decoded.question_for(culprit_portable_roster::engine_ids::MSSQL),
        Some(crate::telemetry::SourceReadQuestion::Mssql(
            culprit_mssql_portable::capture::MssqlQuestion::WorkerStarvation
        ))
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    assert!(allowed.admit_value(&decoded).is_ok());
    assert!(excluded.admit_value(&decoded).is_err());
}

#[test]
fn the_counter_scope_belongs_to_the_original_even_when_the_key_is_unchanged() {
    use culprit_model::{
        NativeIdentity,
        catalog::{NativeCatalogCounters, NativeCatalogDefinition},
        native_counters::NativeCounterSet,
    };
    let point = NativeCounterSet {
        identity: NativeIdentity::new("relation"),
        scope: MeasurementScope::Node,
        counters: vec![],
        properties: [("size".into(), "1".into())].into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let sample = Observation::from_counters("sizes", point.clone()).unwrap();
    assert_eq!(sample.scope, MeasurementScope::Node);
    assert!(!sample.with_scope(MeasurementScope::Database).is_valid_sample());

    let catalog = NativeCatalogDefinition {
        identity: point.identity.clone(),
        object_type: "table".into(),
        properties: Default::default(),
        definition: None,
        predicate: None,
    };
    let key = catalog.key().unwrap();
    let body = ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog, counters: point }));
    let sample = Observation::sample("tables", key, body);
    assert_eq!(sample.scope, MeasurementScope::Node);
    assert!(sample.is_valid_sample());
    assert!(!sample.with_scope(MeasurementScope::Database).is_valid_sample());
}

#[test]
fn a_yugabyte_transaction_that_blocks_without_a_session_is_called_a_transaction() {
    use culprit_protocol::{ActivityWaitOwner, TransactionWaitOwner};
    let roster = culprit_portable_roster::builtin_roster();
    let owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE);
    let blocker = ActivityWaitOwner::Transaction { native_id: "a1b2".into(), owner: TransactionWaitOwner::Active };
    let waiter = serde_json::json!({ "id": "waiter", "state": "active", "blocked_by": "a1b2" });
    let read = culprit_yugabyte_knowledge::interactive::YsqlSessions {
        taken_at: "2026-01-01T00:00:00Z".into(),
        sessions: vec![serde_json::from_value(waiter).unwrap()],
        locks: vec![],
        unresolved_owners: vec![blocker.clone()],
        notes: vec![],
        missing: vec![],
        session_actions: vec![],
        session_actions_note: None,
    };
    let chain = super::yugabyte::bind_sessions(owner, read).blocking.unwrap().chains.remove(0);
    assert_eq!(chain.tree.owner, Some(blocker));
    assert_eq!(chain.headline, "A transaction is reported as blocking 1 session.");
}
