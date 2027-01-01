//! What each engine answers when shared code asks its facts, on rows an engine really records.
//!
//! `dev/rule_mutation.py --answers` silences these answers one by one and expects a test here to notice.
use super::super::{EngineFact, ask};
use crate::telemetry::SourceReadQuestion;
use crate::{CommitPipelineFact, Observation, ObservationBody, SnapshotDraft};
use culprit_model::{FileKind, identity::BlockingRequestState};
use culprit_mysql_knowledge::facts::MysqlFact;
use culprit_mysql_knowledge::metadata_locks::MetadataLockContextDescription;
use culprit_portable_roster::engine_ids;
use culprit_postgres_knowledge::facts::PostgresFact;
use culprit_protocol::source_observation::{ReadScope, ScopeProof};
use culprit_sqlite_knowledge::evidence::SqliteFact;
use serde_json::{Value, json};

fn fact(engine: &str, kind: &str, data: Value) -> EngineFact {
    serde_json::from_value(json!({"engine": engine, "fact": {"kind": kind, "data": data}})).unwrap()
}

fn snapshot_with(fact: EngineFact) -> SnapshotDraft {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    snapshot.server.engine = fact.engine();
    let (source, scope) = match fact.snapshot_binding() {
        Some((_, source, scope)) => (source.to_owned(), scope),
        None => ("health".to_owned(), culprit_model::MeasurementScope::Database),
    };
    snapshot.observations = vec![Observation::new(source, scope, ObservationBody::Engine(fact))];
    snapshot
}

fn multixact() -> EngineFact {
    fact("postgres", "multixact-freeze-age", json!({"subject": "app", "age": 1000.0, "freeze_max_age": 400_000_000.0}))
}

fn cluster() -> EngineFact {
    fact(
        "mysql",
        "cluster-health",
        json!({"ready": false, "connected": true, "primary_component": true, "local_state": "Joined",
               "flow_control_paused": 0.5}),
    )
}

fn file_health() -> EngineFact {
    let mut earlier = culprit_model::ScanReference::dated("2026-03-01T10:00:00Z");
    earlier.id = Some("private-scan".into());
    let mut fact = fact("sqlite", "file-health", json!({"wal_bytes": 4096.0, "before": null}));
    let EngineFact::Sqlite(SqliteFact::FileHealth(health)) = &mut fact else { unreachable!() };
    health.before = Some(culprit_model::measurement::CounterReading {
        at: "2026-03-01T10:00:00Z".into(),
        count: 1024.0,
        reference: Some(earlier),
    });
    fact
}

#[test]
fn file_references_and_node_observations_do_not_publish_sql_definitions() {
    assert!(file_health().definition_fields("/fact").is_empty());
    let yugabyte: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    let node = yugabyte
        .observations
        .iter()
        .find_map(|row| match &row.body {
            ObservationBody::Engine(fact @ EngineFact::Yugabyte(own)) if own.node_resources().is_some() => Some(fact),
            _ => None,
        })
        .expect("the fixture includes node resources");
    assert!(node.definition_fields("/fact").is_empty());
}

/// Who worked on a YugabyteDB node, with a statement whose value nobody has hidden yet.
fn node_work() -> EngineFact {
    let node = "aaaaaaaa111122223333bbbbbbbbbbbb";
    let statement =
        culprit_model::plan::DefinitionPayload::from_redacted_text("SELECT * FROM orders WHERE id = 4711".into());
    let worker = json!({
        "client": {"application": "billing", "user": "batch", "host": "10.2.3.4"}, "database": "shop",
        "query": {"query_id": "42", "qualifiers": {"node": node}}, "statement": statement,
        "session": format!("{node}/812"), "started_at": null, "sessions": 1, "amount": "5",
        "same_tablets": null, "ended": false
    });
    let request = json!({
        "node": node, "from": "2026-03-01T10:00:00Z", "until": "2026-03-01T10:00:30Z",
        "trouble": {"kind": "killed-process", "query_id": null}
    });
    let work = json!({"request": request, "observed_at": "2026-03-01T10:01:00Z", "workers": [worker], "total": "9"});
    fact("yugabyte", "node-work", work)
}

#[test]
fn a_statement_on_a_yugabyte_node_loses_its_values_before_it_is_saved() {
    let mut work = node_work();
    work.redact_sample(culprit_yugabyte_portable::PROFILE.grammar());
    let saved = serde_json::to_string(&work).unwrap();
    assert!(saved.contains("orders") && saved.contains("billing") && !saved.contains("4711"), "{saved}");
}

#[test]
fn a_statement_on_a_yugabyte_node_is_kept_as_a_definition() {
    let work = node_work();
    let [statement] = &work.definition_fields("/fact")[..] else { panic!("one statement") };
    assert!(statement.pointer.ends_with("workers/0/statement"), "{}", statement.pointer);
}

/// Nobody but the engine knows what its fact holds for. A row without a scope belongs to no database.
#[test]
fn a_row_with_a_fact_of_a_file_holds_for_its_database() {
    let row = Observation::engine_sample("wal_file", "", file_health());
    assert_eq!(row.scope, culprit_model::MeasurementScope::Database);
}

#[test]
fn the_health_an_engine_records_reaches_the_counters_summary() {
    let postgres = snapshot_with(multixact());
    let mysql = snapshot_with(cluster());
    let sqlite = snapshot_with(file_health());
    for snapshot in [&postgres, &mysql, &sqlite] {
        assert!(snapshot.has_operational_health(), "{:?}", snapshot.server.engine);
    }
    assert_eq!(postgres.counters_summary().health, [&multixact()]);
    assert_eq!(mysql.counters_summary().health, [&cluster()]);
    assert_eq!(sqlite.counters_summary().health, [&file_health()]);
    let yugabyte: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    assert!(!yugabyte.has_operational_health(), "a node reading is not a health verdict");
    assert!(yugabyte.counters_summary().health.is_empty());
}

#[test]
fn yugabyte_history_loses_its_recorded_wording_and_gets_it_back_in_the_reader_language() {
    let mut recorded: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/yugabyte-demo.json")).unwrap();
    culprit_yugabyte_knowledge::evidence::scan::node_resources_mut(&mut recorded).unwrap().source =
        culprit_model::LocalizedText::new(culprit_model::message!("provider.yugabyte.resources.source"));
    let mut snapshot = recorded.clone();
    snapshot.clear_observation_recorded_text();
    let source = |snapshot: &SnapshotDraft| {
        culprit_yugabyte_knowledge::evidence::scan::node_resources(snapshot).unwrap().source.to_string()
    };
    assert_eq!(source(&snapshot), "");
    snapshot.render_observation_messages();
    assert_eq!(source(&snapshot), source(&recorded));
    assert_ne!(source(&recorded), "");
}

#[test]
fn a_retention_reading_belongs_to_its_own_database_and_a_termination_to_its_own_node() {
    use crate::telemetry::{
        CollectionDescription, PagedSnapshotDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription,
        capture_holds,
    };
    use culprit_protocol::redact::FactShareDisposition;

    let source = |engine, name: &str, dataset| CollectionDescription {
        target: culprit_model::DatabaseIdentity::server(engine, "app", "fixture.invalid", 5432, None).into(),
        partition: culprit_protocol::SourcePartition::Target,
        source: name.into(),
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2026-01-02T03:04:00Z".into(),
            observed_until: "2026-01-02T03:05:00Z".into(),
            records: 0,
            sources: vec![],
        }),
    };
    let coverage = fact("postgres", "retention-coverage", json!({"native_sources": [], "qualified_horizons": []}));
    let cleanup = source(engine_ids::POSTGRES, "cleanup", SnapshotDataset::Cleanup);
    assert!(capture_holds(coverage.clone(), &cleanup));
    assert!(!capture_holds(coverage, &source(engine_ids::YUGABYTE, "cleanup", SnapshotDataset::Cleanup)));

    let node = "0123456789abcdef0123456789abcdef";
    let mut ended = fact(
        "yugabyte",
        "ysql-termination",
        json!({"node": node, "database_oid": 13, "emitter_node": null, "query_id": "42", "started_at": null,
               "ended_at": "2026-01-02T03:04:05Z", "reason": "temp-file-limit", "history_complete": false}),
    );
    let read = culprit_yugabyte_knowledge::evidence::ysql_operational_source(node);
    assert_eq!(ended.incident_extent(), culprit_check_kit::incident_limit::Extent::times(1));
    assert!(capture_holds(ended.clone(), &source(engine_ids::YUGABYTE, &read, SnapshotDataset::Operational)));
    assert!(!capture_holds(ended.clone(), &source(engine_ids::YUGABYTE, "another-node", SnapshotDataset::Operational)));

    // The collector keeps the rows before the read has its last page.
    let while_it_reads = |observed_from: &str| CollectionDescription {
        observation: SourceObservation::paged(PagedSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: observed_from.into(),
            sources: vec![],
        }),
        ..source(engine_ids::YUGABYTE, &read, SnapshotDataset::Operational)
    };
    assert!(capture_holds(ended.clone(), &while_it_reads("2026-01-02T03:04:06Z")));
    assert!(!capture_holds(ended.clone(), &while_it_reads("2026-01-02T03:04:04Z")), "it had not ended by then");
    assert!(
        matches!(ended.withdraw_for_sharing(&mut Default::default()), FactShareDisposition::OutsideSnapshot),
        "a saved row of the collector never enters a shared report"
    );
}

#[test]
fn a_shared_report_leaves_out_what_only_the_collector_saves() {
    use culprit_protocol::redact::FactShareDisposition;
    let (_, request, _) = crate::telemetry::blocking_fixture(true);
    let locks = MetadataLockContextDescription { request, cohort: vec![] };
    for mut fact in [
        EngineFact::Mssql(crate::facts::MssqlFact::ReadableSecondaryRecoveryScope),
        EngineFact::Mysql(MysqlFact::MetadataLockContextScope(Box::new(locks))),
        EngineFact::Postgres(PostgresFact::ReadableSecondaryRecoveryScope),
    ] {
        let shared = fact.withdraw_for_sharing(&mut Default::default());
        assert!(matches!(shared, FactShareDisposition::OutsideSnapshot), "{:?}", fact.engine());
    }
}

#[test]
fn a_shared_report_cuts_a_password_from_the_scan_a_file_is_compared_with() {
    let mut health = file_health();
    let EngineFact::Sqlite(SqliteFact::FileHealth(fact)) = &mut health else { unreachable!() };
    let before = fact.before.as_mut().unwrap();
    before.reference.as_mut().unwrap().id = Some("password=hunter2".into());
    let database = culprit_model::DatabaseIdentity::file(engine_ids::SQLITE, "app", "/data/app.db".into());
    health.redact_for_sharing(
        culprit_sqlite_portable::PROFILE.grammar,
        &database,
        &mut "health".into(),
        &mut crate::redact::SourceLabels::for_test(&engine_ids::SQLITE),
    );
    assert!(!serde_json::to_string(&health).unwrap().contains("hunter2"));
}

/// The row ID of a broken key can be a value of the table.
#[test]
fn a_row_of_sqlite_loses_its_row_ids_before_it_is_saved() {
    let key = json!({"table": "orders", "columns": ["customer_id"], "parent": "customers", "rows": 2, "more": false,
                     "row_ids": ["4711", "4712"]});
    let mut row = ObservationBody::Engine(fact("sqlite", "broken-foreign-keys", json!({"keys": [key]})));
    row.redact_sample(&culprit_sqlite_portable::PROFILE);
    let saved = serde_json::to_string(&row).unwrap();
    assert!(saved.contains("customer_id") && !saved.contains("471"), "{saved}");
}

/// A log file, its catalog entry and the log-rate component of a Hyperscale database.
fn log_facts() -> [EngineFact; 3] {
    let mut io: Value =
        serde_json::from_str(include_str!("../../../../../fixtures/retained/file_io_row.json")).unwrap();
    io["data"]["body"]["data"]["fact"]["data"]["kind"] = json!("log");
    let component =
        serde_json::from_str(include_str!("../../../../../fixtures/retained/hyperscale_log_component.json"));
    [
        serde_json::from_value(io["data"]["body"]["data"].take()).unwrap(),
        fact(
            "mssql",
            "mssql-database-file",
            json!({
                "native_object": "sys.database_files", "kind": "log", "size_basis": "allocated",
                "page_size_bytes": 8192, "observed_at": "2026-03-01T10:00:00Z", "database": "app",
                "native_database_id": "7", "file_id": "2", "file_guid": null, "native_type": "1",
                "type_description": "LOG", "native_state": "0", "state_description": "ONLINE",
                "data_space_id": "0", "logical_name": "app_log", "size_pages": "1024",
                "maximum_size_pages": "-1", "growth": "8192",
                "growth_is_percent": false, "is_read_only": false, "filegroup_read_only": null, "is_sparse": false,
                "database_is_snapshot": false, "used_pages": null
            }),
        ),
        fact("mssql", "hyperscale-log-component", component.unwrap()),
    ]
}

fn index_build(engine: &str, work: (&str, Value)) -> EngineFact {
    let mut data = json!({
        "observed_at": "2026-03-01T10:00:00Z",
        "actor": {"session": {"id": "42", "generation": "backend"}, "request": null, "transaction": null},
        "statement": {"id": "native-statement", "qualifiers": {}},
        "database_oid": "16384", "relation_oid": "16385", "index_oid": "16386",
        "command": "create-index", "phase": "building index"
    });
    data[work.0] = work.1;
    fact(engine, "maintenance-progress", data)
}

fn original() -> culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal {
    culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal {
        reference: crate::test_support::captures::query_reference(),
        context: crate::telemetry::read_context(),
        source_state: culprit_model::SourceState::Collected,
        complete_source_scope: true,
        read_complete: true,
    }
}

#[test]
fn the_commit_report_keeps_only_the_transaction_that_wrote_to_the_log() {
    use crate::facts::MssqlFact;
    use culprit_mssql::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
    let transaction: MssqlCleanupTransaction = serde_json::from_value(json!({
        "session": {"id": "42", "generation": "login"}, "transaction": {"id": "7", "generation": "begin"},
        "observed_time_without_offset": "2020-01-01T08:00:00.000",
        "log_record_count": "3", "log_bytes_used": "512", "row_version_participant": false
    }))
    .unwrap();
    let horizon = EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(MssqlCleanupHorizon {
        oldest_confirmed: Some(Box::new(transaction.clone())),
        oldest_unattributed_versioning: None,
    }));
    assert!(horizon.log_file_reset().is_none());
    let Some(CommitPipelineFact::Engine { fact, .. }) = horizon.commit_observation(original()) else {
        panic!("the cleanup horizon identified a writer")
    };
    assert_eq!(fact, EngineFact::Mssql(MssqlFact::MssqlCleanupTransaction(Box::new(transaction))));
}

#[test]
fn a_commit_report_keeps_the_native_row_that_explains_the_log() {
    let postgres = index_build("postgres", ("work", json!({"kind": "index-build", "progress": {}})));
    let yugabyte = index_build("yugabyte", ("progress", json!({})));
    let [io, file, component] = log_facts();
    for fact in [&postgres, &yugabyte, &file, &component] {
        let Some(CommitPipelineFact::Engine { fact: kept, .. }) = fact.commit_observation(original()) else {
            panic!("{fact:?} explains the log")
        };
        assert_eq!(&kept, fact);
        assert!(fact.log_file_reset().is_none(), "a row that explains log writes is not a file counter");
        assert!(fact.commit_words().is_some_and(|words| !words.summary.as_str().is_empty()), "{fact:?}");
    }
    assert!(matches!(io.commit_observation(original()), Some(CommitPipelineFact::FileIo { point, .. })
        if point.kind == FileKind::Log));
    assert_eq!(io.log_file_reset(), Some(&culprit_model::time::ResetMarker::Unknown));
    assert!(multixact().commit_observation(original()).is_none());
    assert!(multixact().log_file_reset().is_none());
    let shows_maintenance = |fact: &EngineFact| ask!(maintenance, fact, |own| own.maintenance_point().is_some(), false);
    assert!(shows_maintenance(&postgres) && shows_maintenance(&yugabyte));
    assert!(!shows_maintenance(&multixact()));
}

#[test]
fn a_blocking_read_keeps_the_native_fact_of_its_own_request() {
    let (_, mut result, _) = crate::telemetry::blocking_fixture(true);
    let request = result.focus.clone();
    let context = EngineFact::Mysql(MysqlFact::MetadataLockContextScope(Box::new(MetadataLockContextDescription {
        request: result.clone(),
        cohort: vec![],
    })));
    assert_eq!(context.scope_activity_focus(), Some(&request));
    assert_eq!(context.asked_lock_wait(), Some(&result));
    let question =
        SourceReadQuestion::Mysql(culprit_mysql_knowledge::source_question::MysqlQuestion::MetadataLockContext);
    assert_eq!(context.question_for(engine_ids::MYSQL), Some(question));
    assert_eq!(context.question_for(engine_ids::POSTGRES), None);

    let (source, _) = crate::analysis::views::focused_blocking::tests::evidence(true);
    let (snapshot, blocked) = source.observation.focused_blocking_result().unwrap();
    result = blocked.clone();
    let key = &mut result.focus.original.key;
    key.request = Some(culprit_model::NativeActivityIdentity {
        id: "statement".into(),
        generation: "2020-01-01T11:59:00.000000Z".into(),
    });
    result.focus.parent.native_key = culprit_protocol::NativeRecordIdentity::Activity(key.clone());
    result.focus.original.session_context = Some(Box::new(crate::telemetry::ActivitySessionContext {
        lifecycle: culprit_model::identity::SessionLifecycle::Running,
        login_age_ms: None,
        last_request_end_age_ms: None,
        client_library: None,
        client_process_id: None,
        native: Some(Box::new(crate::telemetry::SessionNativeContext::Postgres(
            culprit_postgres_knowledge::family::activity_point::BackendSample {
                database_oid: Some("16384".into()),
                database_name: Some("db".into()),
                backend_type: Some("client backend".into()),
                ..Default::default()
            },
        ))),
    }));
    let mut progress = index_build("postgres", ("work", json!({"kind": "index-build", "progress": {}})));
    let EngineFact::Postgres(PostgresFact::MaintenanceProgress(point)) = &mut progress else { unreachable!() };
    point.observed_at.clone_from(&snapshot.at);
    point.actor = result.focus.original.key.clone();
    point.statement = result.focus.statement_identity.clone();
    point.command =
        culprit_postgres_knowledge::family::maintenance_command::MaintenanceCommand::CreateIndexConcurrently;
    point.phase = "waiting for writers before build".into();
    let read = |result: crate::telemetry::ActivityBlockingFocusResult| {
        let progress = EngineFact::Postgres(PostgresFact::BlockingMaintenanceProgress(point.clone()));
        crate::telemetry::SourceObservation::focused_blocking(snapshot.clone(), result, Some(progress))
    };
    assert!(read(result.clone()).covers_request());
    result.request_end = BlockingRequestState::Changed;
    assert!(!read(result).covers_request(), "the build belongs to the statement that was blocked");
}
