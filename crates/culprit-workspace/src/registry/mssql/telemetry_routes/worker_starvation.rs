//! Composed SQL Server worker-starvation source-question tests driven through the installed SQL Server binding.
use super::*;
use culprit_core::{
    evidence::test_support::worker_starvation_basis,
    facts::{EngineFact, MssqlFact},
};
use culprit_mssql::resources::schedulers::MSSQL_SCHEDULER_FIELDS;

fn instance_resource() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
    }
}

fn authority(edition: i64) -> Replies {
    if edition == 5 {
        vec![Ok(vec![database_context(5)])]
    } else {
        vec![Ok(vec![instance_metadata()]), Ok(vec![instance_epoch(100)]), Ok(vec![database_context(3)])]
    }
}

fn worker_row(edition: i64) -> NativeRow {
    let raw =
        replace(&activity_metadata_row(42), &[("edition", Val::Int(edition)), ("blocking_session_id", Val::Int(0))]);
    let mut fields: Vec<(String, Val)> = raw.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect();
    fields.extend([
        ("worker_visibility".into(), Val::Int(1)),
        ("worker_row_kind".into(), Val::Int(1)),
        ("worker_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_task_state".into(), Val::Text("RUNNING".into())),
        ("worker_scheduler_id".into(), Val::Int(0)),
        ("worker_node_id".into(), Val::Int(0)),
        ("worker_scheduler_queue_count".into(), Val::Int(1)),
        ("worker_session_id".into(), Val::Int(42)),
        ("worker_request_id".into(), Val::Int(0)),
        ("worker_execution_context_id".into(), Val::Int(1)),
        ("assigned_worker_address".into(), Val::Text("0000000000000002".into())),
        ("worker_current_task_address".into(), Val::Text("0000000000000001".into())),
        ("worker_created_ms_ticks".into(), Val::Int(10)),
        ("task_bound_ms_ticks".into(), Val::Int(11)),
        ("worker_state".into(), Val::Text("RUNNING".into())),
        ("is_preemptive".into(), Val::Int(0)),
        ("worker_waiting_task_address".into(), Val::Null),
        ("worker_wait_session_id".into(), Val::Null),
        ("worker_wait_execution_context_id".into(), Val::Null),
        ("worker_wait_request_id".into(), Val::Null),
        ("worker_wait_scheduler_id".into(), Val::Null),
        ("worker_wait_node_id".into(), Val::Null),
        ("worker_wait_type".into(), Val::Null),
        ("worker_wait_ms".into(), Val::Null),
        ("worker_blocking_task_address".into(), Val::Null),
        ("worker_blocking_session_id".into(), Val::Null),
        ("worker_blocking_execution_context_id".into(), Val::Null),
    ]);
    let refs: Vec<(&str, Val)> = fields.iter().map(|(key, value)| (key.as_str(), value.clone())).collect();
    NativeRow::of(&refs)
}

fn participant(ordinal: usize, row: &NativeRow) -> NativeRow {
    let get = |name: &str| row.columns().find(|(k, _)| *k == name).map(|(_, v)| v.clone()).unwrap();
    NativeRow::of(&[
        ("ordinal", Val::Int(ordinal as i64)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("checked_plan_handle", Val::Text("CD".repeat(64))),
        ("checked_plan_hash", Val::Text("FEDCBA9876543210".into())),
        ("checked_session_id", get("session_id")),
        ("checked_session_generation", get("session_generation")),
        ("checked_request_id", get("request_id")),
        ("checked_request_generation", get("request_generation")),
        ("checked_sql_handle", get("sql_handle")),
        ("checked_begin", get("statement_start")),
        ("checked_end", get("statement_end")),
        ("checked_database_id", get("request_database_id")),
        ("checked_wait_type", get("wait_type")),
        ("checked_wait_resource", get("wait_resource")),
        ("checked_query_hash", get("query_hash")),
    ])
}

fn details(id: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

fn replies(edition: i64) -> Replies {
    let mut rows = if edition == 5 { vec![Ok(vec![azure_platform()])] } else { vec![] };
    rows.extend(authority(edition));
    let native = worker_row(edition);
    let check = participant(0, &native);
    rows.extend([
        Ok(vec![native]),
        Ok(vec![check.clone()]),
        Ok(vec![details(42, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
    ]);
    rows.extend(authority(edition));
    rows.extend(authority(edition));
    rows
}

fn build_question_request(description: CollectionDescription, record: TelemetryRecord) -> CollectionRequest {
    let capture = CaptureIdentity {
        observation_id: "controlled-worker-original".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-worker-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    assert!(description.partition_is_consistent());
    assert!(record.is_valid());
    let original =
        ExportedRecord::new_in(&description, &capture, record, roster.require(&description.target.engine()).unwrap())
            .unwrap();
    let basis = DiagnosticEvidenceRef::from_export(&description, &digest(b"worker-original"), &original, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: description.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedWorkerQueue),
    };
    let context = focus.original_context(&description).unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    assert!(focus.matches_basis(&description, &original, &execution));
    CollectionRequest {
        subject: execution.subject(),
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: CollectionBudget::upper_limits(),
    }
}

async fn database_worker_request(edition: i64, writable: bool) -> CollectionRequest {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let threadpool = replace(
        &activity_metadata_row(42),
        &[
            ("edition", Val::Int(edition)),
            ("updateability", Val::Text(role.into())),
            ("wait_type", Val::Text("THREADPOOL".into())),
            ("wait_ms", Val::Int(1000)),
            ("wait_resource", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("incarnation", if edition == 5 { Val::Text("logical-guid".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical-guid".into()) } else { Val::Null }),
            (
                "replica_id",
                if edition == 5 { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            ),
        ],
    );
    let auth = replace(
        &database_context(edition),
        &[
            ("updateability", Val::Text(role.into())),
            ("incarnation", if edition == 5 { Val::Text("logical-guid".into()) } else { Val::Null }),
            ("physical_incarnation", if edition == 5 { Val::Text("physical-guid".into()) } else { Val::Null }),
            (
                "replica_id",
                if edition == 5 { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            ),
        ],
    );
    let data = if edition == 5 {
        vec![Ok(vec![azure_platform()]), Ok(vec![auth.clone()]), Ok(vec![threadpool]), Ok(vec![auth])]
    } else {
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![auth.clone()]),
            Ok(vec![threadpool]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![auth]),
        ]
    };
    let baseline = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Activity { focus: None },
        budget: CollectionBudget::default(),
    };
    let (mut src, _) = source(data, &baseline, Some(1));
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(records.len(), 1);
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    build_question_request(description, records.into_iter().next().unwrap())
}

async fn shared_instance_worker_request() -> CollectionRequest {
    let denied = || Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "fixture denial")));
    let clock = || {
        NativeRow::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
            ("metadata_visibility", Val::Int(0)),
        ])
    };
    let scheduler_columns: Vec<NativeRow> =
        MSSQL_SCHEDULER_FIELDS.iter().map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect();
    let schedulers_row = NativeRow::of(&[
        ("scheduler_id", Val::Int(0)),
        ("parent_node_id", Val::Int(3)),
        ("cpu_id", Val::Int(6)),
        ("status", Val::Text("VISIBLE ONLINE".into())),
        ("is_online", Val::Bool(true)),
        ("is_idle", Val::Bool(false)),
        ("failed_to_create_worker", Val::Null),
        ("current_tasks_count", Val::Int(8)),
        ("runnable_tasks_count", Val::Int(3)),
        ("current_workers_count", Val::Int(12)),
        ("active_workers_count", Val::Int(6)),
        ("work_queue_count", Val::Int(9_007_199_254_740_993)),
        ("pending_disk_io_count", Val::Int(0)),
        ("preemptive_switches_count", Val::Int(72)),
        ("context_switches_count", Val::Int(140)),
        ("idle_switches_count", Val::Int(12)),
        ("load_factor", Val::Int(9)),
        ("yield_count", Val::Int(160)),
        ("last_timer_activity", Val::Int(402101)),
        ("total_cpu_usage_ms", Val::Int(512)),
        ("total_scheduler_delay_ms", Val::Int(2)),
        ("ideal_workers_limit", Val::Int(14)),
        ("queued_disk_io_count", Val::Int(1)),
        ("total_enqueued_tasks", Val::Int(11)),
        ("total_signal_time", Val::Int(6)),
        ("total_waits_completed", Val::Int(3)),
    ]);
    let op_req = CollectionRequest {
        subject: CollectionSubject::Shared { resource: instance_resource() },
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget { page_rows: 2, ..Default::default() },
    };
    let (mut src, _) = source(
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![clock()]),
            denied(),
            denied(),
            denied(),
            denied(),
            denied(),
            Ok(scheduler_columns),
            Ok(vec![schedulers_row]),
            denied(),
            denied(),
            denied(),
            Ok(vec![clock()]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
        ],
        &op_req,
        Some(1),
    );
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let scheduler = records
        .into_iter()
        .find(|record| {
            matches!(record, TelemetryRecord::Operational(obs) if obs.source == culprit_core::source_id::SCHEDULERS)
        })
        .unwrap();
    build_question_request(description, scheduler)
}

async fn shared_azure_node_worker_request() -> CollectionRequest {
    // Obtain the authentic Azure Hyperscale Node member and partition from the installed binding.
    let baseline = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::Activity { focus: None },
        budget: CollectionBudget::default(),
    };
    let (mut src, _) = source(
        vec![
            Ok(vec![azure_platform()]),
            Ok(vec![database_context(5)]),
            Ok(vec![activity_metadata_row(42)]),
            Ok(vec![database_context(5)]),
        ],
        &baseline,
        Some(1),
    );
    let azure = src.describe().await.unwrap();
    let _ = drain_stream(src.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let SourcePartition::InstanceLocal { member: Some(node), .. } = &azure.partition else {
        panic!("expected Azure Hyperscale Node partition")
    };
    assert_eq!(node.kind, SharedResourceKind::Node);
    let activity = azure.observation.activity().unwrap();
    let (mut desc, records) = worker_starvation_basis(true);
    desc.target = CollectionTarget::Shared(node.clone());
    desc.partition = azure.partition.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut desc.observation else { panic!() };
    snapshot.observed_from = activity.observed_from.clone();
    snapshot.observed_until = activity.observed_until.clone();
    build_question_request(desc, records.into_iter().next().unwrap())
}

#[tokio::test]
async fn one_setup_is_inside_fourteen_and_a_tighter_caller_cannot_spend_it_on_final_verification() {
    let base = database_worker_request(3, true).await;
    assert!(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation).selector().matches(&base));
    assert!(
        !RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::WorkerStarvation
        )))
        .matches(&base)
    );
    for (total, verified) in [(14, true), (13, false)] {
        let mut req = base.clone();
        req.budget.max_queries = total;
        let (mut source, _) = source(replies(3), &req, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.partition_is_consistent());
        assert_eq!(source.query_count(), 10);
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_valid());
        let _ = export_roundtrip(&description, &format!("worker-{total}"), rows[0].clone());
        let finish = source.finish().await;
        if verified {
            assert_eq!(finish.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 13);
        } else {
            assert_eq!(CollectionStop::from_error(&finish.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 12);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn shared_question_retains_the_native_member_and_readonly_database_execution_remains_distinct() {
    for shared in [false, true] {
        let req = if shared { shared_instance_worker_request().await } else { database_worker_request(3, false).await };
        let mut native = replies(3);
        if !shared {
            for index in [2, 3, 9, 12] {
                for row in native[index].as_mut().unwrap() {
                    *row = replace(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
                }
            }
        }
        let (mut source, _) = source(native, &req, Some(1));
        let description = source.describe().await.unwrap();
        let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlWorkerStarvation(point))),
            ..
        }) = &rows[0]
        else {
            panic!("expected worker starvation observation")
        };
        assert_eq!(matches!(description.target, CollectionTarget::Shared(_)), shared);
        assert_eq!(point.context.database_writable, if shared { None } else { Some(false) });
        assert!(worker_point_fits_source(point, &description));
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn construction_with_setup_only_refuses_without_native_open_and_broad_snapshot_cannot_activate_the_question() {
    let mut req = database_worker_request(3, true).await;
    req.budget.max_queries = 1;
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    let Err(error) = MssqlBinding(driver).telemetry_source(&req) else { panic!("expected setup-only QueryLimit") };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    assert!(trace.calls().is_empty());
    assert_eq!(trace.close_count(), 0);

    req.budget = CollectionBudget::default();
    req.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation));
    let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(&req).is_err());
    assert!(trace.calls().is_empty());
    assert_eq!(trace.close_count(), 0);
}

#[tokio::test]
async fn cancelled_native_read_remains_owned_until_close_and_cannot_finish_a_public_answer() {
    let req = database_worker_request(3, true).await;
    let (mut source, trace) = source(replies(3), &req, Some(1));
    trace.pause_on_query(4);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.describe()).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn capped_native_rosters_stay_partial_and_azure_counts_include_the_same_final_owner_check() {
    let mut req = database_worker_request(3, true).await;
    req.budget.max_snapshot_rows = 2;
    let mut native = replies(3);
    native[3] = Ok(vec![worker_row(3); 2]);
    let (mut source, _) = source(native, &req, Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(description.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Partial);
    let records = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlWorkerStarvation(point))),
        ..
    }) = &records[0]
    else {
        panic!("expected worker starvation observation")
    };
    assert!(point.tasks_limited);
    assert_eq!(point.tasks.len(), 1);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    for shared in [false, true] {
        let req =
            if shared { shared_azure_node_worker_request().await } else { database_worker_request(5, true).await };
        let (mut source, _) = self::source(replies(5), &req, Some(1));
        source.describe().await.unwrap();
        assert_eq!(source.query_count(), 7);
        drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
