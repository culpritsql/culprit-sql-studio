//! Composed SQL Server current-execution-profile tests routed through `MssqlBinding`.

use culprit_model::Counter;
use culprit_mssql::request_work::execution_profile::NativeExecutionFocus;
use culprit_mssql::request_work::{
    MssqlCurrentPlanUnavailable,
    execution_profile::{
        CurrentExecutionProfileEvidence, ExecutionTaskContext, MssqlExecutionOperators, MssqlExecutionProfiles,
        MssqlExecutionProfilesUnavailable, MssqlParallelExchangeWait, execution_relational_inputs_match,
    },
    original::MssqlCurrentRequestPlan,
};

use culprit_mssql_portable::capture::MssqlQuestion;

use super::{
    current_request_work::{self as current, finished_runs, runs_in, text_only},
    *,
};
use crate::mssql::{EngineFact, MssqlFact};
use culprit_core::{Observation, ObservationBody};
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, error_detail::CollectionStop,
    identity::FocusedRequestMembership, plan::digest, workload::StatementOrigin,
};
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode, Result},
    plan::{
        NodeKind,
        facts::{RelationalInputKind, RelationalInputProvenance},
    },
};
use culprit_mssql_host::native::capture_budgets;
use culprit_protocol::{
    ActivityCondition, CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    SourceShutdown, TelemetryStream, collector_fleet::ActivityPolicy,
};

const SELECTED_SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-profile-literal'";
const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-profile-literal'" QueryHash="0x0123456789ABCDEF" QueryPlanHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="true" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="999" ActualExecutions="1" ActualCPUms="987" /></RunTimeInformation><TableScan><Object Database="[shop]" Schema="[dbo]" Table="[items]"/><Predicate><ScalarOperator ScalarString="[secret]='private-profile-literal'"/></Predicate></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

const MODULE_SQL: &str = "SELECT r.id FROM @Rows r";
const MODULE_PREFIX: &str =
    "CREATE PROC dbo.consume @secret nvarchar(100)='private-parameter-default',@Rows dbo.RowsType READONLY AS ";
const MODULE_XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT r.id FROM @Rows r" QueryHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="false" EstimateRows="1" EstimatedTotalSubtreeCost="1"><TableScan><Object Table="[@Rows]" Alias="[r]"/></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

fn module_offset() -> u32 {
    (MODULE_PREFIX.encode_utf16().count() * 2).try_into().unwrap()
}

fn cache(at: &str, generation: i64) -> NativeRow {
    let row = replace(
        &current::cache(at, generation),
        &[
            ("plan", Val::Text(XML.into())),
            ("plan_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)),
            ("statement", Val::Text(SELECTED_SQL.into())),
            ("statement_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(SELECTED_SQL.into())),
            ("source_text_bytes", Val::Int((SELECTED_SQL.encode_utf16().count() * 2) as i64)),
        ],
    );
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([("module_database_id", Val::Null), ("module_object_id", Val::Null), ("module_number", Val::Null)]);
    NativeRow::of(&fields)
}

fn module_cache(at: &str) -> NativeRow {
    let header = format!("{MODULE_PREFIX}{MODULE_SQL}");
    replace(
        &cache(at, 4),
        &[
            ("statement_start_offset", Val::Int(i64::from(module_offset()))),
            ("statement", Val::Text(MODULE_SQL.into())),
            ("statement_bytes", Val::Int((MODULE_SQL.encode_utf16().count() * 2) as i64)),
            ("plan", Val::Text(MODULE_XML.into())),
            ("plan_bytes", Val::Int((MODULE_XML.encode_utf16().count() * 2) as i64)),
            ("text_prefix", Val::Text(header.clone())),
            ("source_text_bytes", Val::Int((header.encode_utf16().count() * 2) as i64)),
            ("module_database_id", Val::Int(7)),
            ("module_object_id", Val::Int(1001)),
            ("module_number", Val::Int(1)),
        ],
    )
}

fn layout(visible: bool, available: bool) -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Bool(visible)),
        ("last_actual", Val::Int(1)),
        ("live_xml", Val::Int(1)),
        ("profiles", Val::Int(1)),
        ("thread_profiles", Val::Int(i64::from(available))),
        ("request_page_server_read_capability", Val::Int(2)),
    ])
}

fn task(at: &str, address: i64) -> NativeRow {
    let base = replace(
        &database_context(3),
        &[
            ("observed_at", Val::Text(at.into())),
            ("session_id", Val::Int(42)),
            ("session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
            ("request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
            ("transaction_id", Val::Null),
            ("transaction_start", Val::Null),
            ("sql_handle", Val::Text("AABB".into())),
            ("blocking_session_id", Val::Int(0)),
            ("wait_type", Val::Text("CXCONSUMER".into())),
        ],
    );
    let mut fields = base.columns().map(|(key, value)| (key.to_owned(), value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("worker_visibility".into(), Val::Int(1)),
        ("worker_row_kind".into(), Val::Int(1)),
        ("worker_task_address".into(), Val::Text(format!("{address:016X}"))),
        ("worker_task_state".into(), Val::Text("RUNNING".into())),
        ("worker_scheduler_id".into(), Val::Int(0)),
        ("worker_node_id".into(), Val::Int(0)),
        ("worker_scheduler_queue_count".into(), Val::Int(1)),
        ("worker_session_id".into(), Val::Int(42)),
        ("worker_request_id".into(), Val::Int(0)),
        ("worker_execution_context_id".into(), Val::Int(address)),
        ("assigned_worker_address".into(), Val::Text(format!("{:016X}", address + 100))),
        ("worker_current_task_address".into(), Val::Text(format!("{address:016X}"))),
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
    NativeRow::of(&fields.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

fn profile(thread: i64, rows: i64) -> NativeRow {
    NativeRow::of(&[
        ("row_kind", Val::Text("profile".into())),
        ("profiles_observed_from", Val::Text("2020-01-01T06:00:00.3Z".into())),
        ("node_id", Val::Int(0)),
        ("thread_id", Val::Int(thread)),
        ("task_address", Val::Text(format!("{thread:016X}"))),
        ("physical_operator_name", Val::Text("Table Scan".into())),
        ("row_count", Val::Int(rows)),
        ("actual_read_row_count", Val::Int(rows)),
        ("estimate_row_count", Val::Int(100)),
        ("elapsed_time_ms", Val::Int(12)),
        ("cpu_time_ms", Val::Int(0)),
        ("logical_read_count", Val::Int(2)),
        ("physical_read_count", Val::Null),
        ("read_ahead_count", Val::Null),
        ("write_page_count", Val::Int(0)),
        ("end_of_scan_count", Val::Int(0)),
        ("scan_count", Val::Int(1)),
        ("rebind_count", Val::Int(0)),
        ("rewind_count", Val::Int(0)),
        ("open_time", Val::Int(0)),
        ("close_time", Val::Int(0)),
        ("database_id", Val::Int(7)),
        ("object_id", Val::Int(101)),
        ("index_id", Val::Int(0)),
    ])
}

fn guard() -> NativeRow {
    let row = current::point("2020-01-01T06:00:00.5Z");
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("row_kind", Val::Text("guard".into())),
        ("profiles_observed_from", Val::Text("2020-01-01T06:00:00.3Z".into())),
        ("session_established", Val::Bool(true)),
        ("request_count", Val::Int(1)),
        ("selected_database_id", Val::Int(7)),
        ("selected_database_name", Val::Text("shop".into())),
        ("reader_session_id", Val::Int(90)),
        ("reader_session_generation", Val::Text("2020-01-01T03:00:00.0030000".into())),
        ("database_updateability", Val::Text("READ_WRITE".into())),
        ("request_page_server_read_capability", Val::Int(2)),
    ]);
    NativeRow::of(&fields)
}

fn binding_row() -> NativeRow {
    NativeRow::of(&[("plan_handle", Val::Text("0xCCDD".into())), ("sql_handle", Val::Text("0xAABB".into()))])
}

fn replies() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z", Some("READ_WRITE"))]),
        Ok(vec![current::point("2020-01-01T06:00:00.1Z")]),
        Ok(vec![task("2020-01-01T06:00:00.15Z", 1), task("2020-01-01T06:00:00.15Z", 2)]),
        Ok(vec![layout(true, true)]),
        Ok(vec![text_only(&cache("2020-01-01T06:00:00.2Z", 4))]),
        Ok(vec![profile(1, 1), profile(2, 9_007_199_254_740_993), guard()]),
        Ok(vec![task("2020-01-01T06:00:00.6Z", 1), task("2020-01-01T06:00:00.6Z", 2)]),
        Ok(vec![text_only(&cache("2020-01-01T06:00:00.7Z", 4))]),
        Ok(vec![current::point("2020-01-01T06:00:00.8Z")]),
        Ok(runs_in(&cache("2020-01-01T06:00:00.7Z", 4))),
        Ok(vec![binding_row()]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_WRITE"))]),
    ]
}

fn module_replies() -> Replies {
    let mut native = replies();
    native[3] = Ok(vec![replace(
        &current::point("2020-01-01T06:00:00.1Z"),
        &[("checked_begin", Val::Int(i64::from(module_offset())))],
    )]);
    native[6] = Ok(vec![text_only(&module_cache("2020-01-01T06:00:00.2Z"))]);
    let rows = replace(
        &profile(0, 10_000),
        &[
            ("task_address", Val::Text("0000000000000001".into())),
            ("estimate_row_count", Val::Int(1)),
            ("end_of_scan_count", Val::Int(1)),
            ("open_time", Val::Int(100)),
            ("close_time", Val::Int(110)),
        ],
    );
    native[7] = Ok(vec![rows, replace(&guard(), &[("checked_begin", Val::Int(i64::from(module_offset())))])]);
    native[9] = Ok(vec![text_only(&module_cache("2020-01-01T06:00:00.7Z"))]);
    native[10] = Ok(vec![replace(
        &current::point("2020-01-01T06:00:00.8Z"),
        &[("checked_begin", Val::Int(i64::from(module_offset())))],
    )]);
    native[11] = Ok(runs_in(&module_cache("2020-01-01T06:00:00.7Z")));
    native
}

/// Run the real Census -> CurrentRequestWork -> SourceReadFocus nomination chain through `MssqlBinding`.
async fn execution_profile_request(writable: bool, begin: u32) -> CollectionRequest {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let (basis_source, _basis, focus) = census_request_focus(writable, begin, Some("CXCONSUMER")).await;
    let mut prior_work = current::replies();
    for (index, response) in prior_work.iter_mut().enumerate() {
        let clock = match index {
            0..=2 => "2020-01-01T05:59:59.1Z",
            3 => "2020-01-01T05:59:59.2Z",
            4 => "2020-01-01T05:59:59.3Z",
            5 => "2020-01-01T05:59:59.4Z",
            6 => "2020-01-01T05:59:59.5Z",
            _ => "2020-01-01T05:59:59.9Z",
        };
        if let Ok(rows) = response {
            for row in rows {
                *row = replace(
                    row,
                    &[
                        ("observed_at", Val::Text(clock.into())),
                        ("updateability", Val::Text(role.into())),
                        ("checked_begin", Val::Int(i64::from(begin))),
                        ("statement_start_offset", Val::Int(i64::from(begin))),
                    ],
                );
            }
        }
    }
    let work_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::CurrentRequestWork,
            Box::new(focus.clone()),
        ),
        budget: CollectionBudget::default(),
    };
    let (mut work_source, work_trace) = open_source(prior_work, &work_request, Some(1));
    let work_description = work_source.describe().await.unwrap();
    let mut work_records = drain(&mut *work_source, TelemetryStream::OperationalSamples).await;
    assert_eq!(work_source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(work_source.query_count(), 11);
    assert_eq!(work_source.close().await, SourceShutdown::Quiescent);
    assert_eq!(work_trace.close_count(), 1);
    assert_eq!(work_records.len(), 1);

    let work_capture = CaptureIdentity {
        observation_id: "scripted-prior-current-work".into(),
        revision: Some(CaptureRevision {
            outbox_id: "scripted-prior-current-work-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        }),
    };
    let engine = culprit_portable_roster::builtin_roster().require(&work_description.target.engine()).unwrap();
    let work_exported =
        ExportedRecord::new_in(&work_description, &work_capture, work_records.remove(0), engine).unwrap();
    let work_ref = DiagnosticEvidenceRef::from_export(
        &work_description,
        &digest(b"scripted-prior-current-work-manifest"),
        &work_exported,
        0,
    )
    .unwrap();
    let mut episode = DiagnosticEpisode::start(
        basis_source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: focus.original.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse(&focus.original_observed_at).unwrap(),
        focus.parent.clone(),
    )
    .unwrap();
    episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: work_ref.clone() });
    let source_focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &episode,
        &work_description,
        &work_ref,
        &work_exported,
    )
    .unwrap()
    .unwrap();
    let SourceReadPrerequisite::Mssql(proof) = &source_focus.prerequisite else { panic!("a question of SQL Server") };
    let original = proof.execution().unwrap().request.as_ref();
    let context = NativeReadContext {
        target: original.target.clone(),
        partition: original.partition.clone(),
        observed_from: original.original_observed_at.clone(),
        observed_until: original.original_observed_at.clone(),
        database_writable: original.database_writable,
    };
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead {
            execution: Box::new(SourceReadExecutionScope::from_context(source_focus.question, &context).unwrap()),
            focus: Box::new(source_focus),
        },
        budget: CollectionBudget::default(),
    }
}

pub(crate) async fn question() -> (CollectionRequest, Replies) {
    (execution_profile_request(true, 0).await, replies())
}

fn extract_profile_point(records: &[TelemetryRecord]) -> &MssqlCurrentExecutionProfilePoint {
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCurrentExecutionProfile(point))),
        ..
    }) = &records[0]
    else {
        panic!("expected MssqlCurrentExecutionProfile operational observation")
    };
    point
}

fn assert_exported(description: &CollectionDescription, record: &TelemetryRecord) {
    let capture = CaptureIdentity {
        observation_id: "scripted-execution-profile".into(),
        revision: Some(CaptureRevision {
            outbox_id: "scripted-execution-profile-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "3".into(),
        }),
    };
    let engine = culprit_portable_roster::builtin_roster().require(&description.target.engine()).unwrap();
    let exported = ExportedRecord::new_in(description, &capture, record.clone(), engine).unwrap();
    assert_eq!(exported.capture, capture);
}

#[tokio::test]
async fn bound_execution_profile_threads_and_parser_context_flow_through_binding_without_cached_runtime() {
    for writable in [true, false] {
        let request = execution_profile_request(writable, 0).await;
        let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
        let mut native = replies();
        for rows in native.iter_mut().flatten() {
            for row in rows {
                *row = replace(
                    row,
                    &[("updateability", Val::Text(role.into())), ("database_updateability", Val::Text(role.into()))],
                );
            }
        }
        let (mut source, trace) = open_source(native, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        assert_eq!(description.observation.snapshot().unwrap().coverage_state().unwrap(), SourceState::Partial);
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), 1);
        assert_exported(&description, &records[0]);
        assert_eq!(source.query_count(), 16);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 16);

        let point = extract_profile_point(&records);
        assert!(point.is_valid());
        assert!(CurrentExecutionProfileEvidence::from_point(point).unwrap().has_relational_input_context());
        let MssqlExecutionProfiles::Observed { rows, operators, .. } = &point.profiles else { panic!() };
        assert_eq!(rows[1].counters.rows_returned.as_deref(), Some("9007199254740993"));
        assert!(rows[0].counters.physical_reads.is_none());
        let MssqlExecutionOperators::Observed { nodes, .. } = operators else { panic!() };
        assert_eq!(nodes[0].kind, NodeKind::Scan);
        assert_eq!(nodes[0].parallel, Some(true));
        assert!(nodes[0].object.as_deref().unwrap().contains("items"));
        let evidence = CurrentExecutionProfileEvidence::from_point(point).unwrap();
        assert!(evidence.nodes[0].rows_returned.uneven());
        assert_eq!(evidence.nodes[0].threads[0].task_context, ExecutionTaskContext::CheckedAtBounds);
        let encoded = serde_json::to_string(&(&description, &records)).unwrap();
        assert!(!encoded.contains("private-profile-literal"));
        let compact = serde_json::to_value(nodes).unwrap();
        assert!(compact[0].get("act_rows").is_none());
        assert!(compact[0].get("runtime").is_none(), "cached actual counters never become current execution facts");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);

        let calls = trace.calls();
        assert_eq!(calls.iter().filter(|call| call.sql.contains("FROM sys.dm_exec_query_stats stats")).count(), 1);
        assert_eq!(
            calls.iter().filter(|call| call.sql.contains("worker.worker_address=task.worker_address")).count(),
            2
        );
        assert_eq!(calls.iter().filter(|call| call.sql.contains("FROM sys.dm_exec_query_profiles p")).count(), 1);
        assert!(calls.iter().all(|call| !call.sql.contains("STATISTICS PROFILE ON")
            && !call.sql.contains("SET STATISTICS XML")
            && !call.sql.contains("total_worker_time")));
    }
}

#[tokio::test]
async fn bound_empty_hidden_and_absent_profiling_preserve_request_work_through_binding() {
    let request = execution_profile_request(true, 0).await;
    for unavailable in ["empty", "absent", "hidden"] {
        let mut native = replies();
        if unavailable == "empty" {
            native[7] = Ok(vec![guard()]);
        } else {
            native[5] = Ok(vec![layout(unavailable != "hidden", false)]);
            native.remove(7).unwrap();
        }
        let (mut source, trace) = open_source(native, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), 1);
        assert_exported(&description, &records[0]);
        let point = extract_profile_point(&records);
        assert_eq!(point.work.as_ref().unwrap().reads, Some(Counter::new(9_007_199_254_740_993)));
        let evidence = CurrentExecutionProfileEvidence::from_point(point).unwrap();
        assert!(evidence.nodes.is_empty());
        if unavailable == "empty" {
            assert!(matches!(&point.profiles, MssqlExecutionProfiles::Observed { rows, .. } if rows.is_empty()));
        } else {
            assert!(matches!(point.profiles, MssqlExecutionProfiles::Unavailable { .. }));
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), if unavailable == "empty" { 16 } else { 15 });
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_native_errors_and_cancellation_stop_before_publishing_or_final_dispatch() {
    let request = execution_profile_request(true, 0).await;
    for index in [4, 5, 6, 7, 8, 9, 10, 11, 12, 15] {
        let mut native = replies();
        native[index] = Err(ScriptError::Source(Error::new(ErrorCode::QueryFailed, "controlled native failure")));
        let (mut source, trace) = open_source(native, &request, Some(1));
        assert!(source.describe().await.is_err());
        assert_eq!(source.query_count(), index as u32 + 1);
        assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let mut native = replies();
        native[7] = Err(ScriptError::Stopped(stop));
        let (mut source, trace) = open_source(native, &request, Some(1));
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        assert_eq!(source.query_count(), 8);
        assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    trace.pause_on_query(7);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.describe()).await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.finish().await.is_err());
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn bound_replaced_actor_plan_or_cache_generation_never_publishes_a_bound_operator() {
    let request = execution_profile_request(true, 0).await;
    for defect in ["login", "request", "statement", "plan", "cache-generation", "guard-plan"] {
        let mut native = replies();
        if defect == "cache-generation" {
            let later = [("compiled_later", Val::Bool(true))];
            native[11] = Ok(vec![replace(&finished_runs(5), &later)]);
        } else if defect == "guard-plan" {
            native[7] =
                Ok(vec![profile(1, 1), replace(&guard(), &[("checked_plan_handle", Val::Text("EEFF".into()))])]);
        } else {
            let changes = match defect {
                "login" => vec![("checked_session_generation", Val::Text("2020-01-01T04:00:01.0030000".into()))],
                "request" => vec![("checked_request_generation", Val::Text("2020-01-01T05:59:01.0030000".into()))],
                "statement" => vec![("checked_sql_handle", Val::Text("EEFF".into()))],
                _ => vec![("checked_plan_handle", Val::Text("EEFF".into()))],
            };
            native[10] = Ok(vec![replace(&current::point("2020-01-01T06:00:00.8Z"), &changes)]);
        }
        // Without the finished runs of the same plan, nothing asks where the parameters came from.
        let unasked = match defect {
            "guard-plan" => 0,
            "cache-generation" => 1,
            _ => 2,
        };
        native.drain(13 - unasked..13);
        let (mut source, trace) = open_source(native, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), 1);
        assert_exported(&description, &records[0]);
        let point = extract_profile_point(&records);
        if matches!(defect, "login" | "request" | "statement") {
            assert_eq!(point.membership, FocusedRequestMembership::NotObserved);
            assert!(point.work.is_none());
        } else if defect == "cache-generation" {
            assert!(matches!(
                point.profiles,
                MssqlExecutionProfiles::Observed { operators: MssqlExecutionOperators::Unavailable { .. }, .. }
            ));
        } else {
            assert!(matches!(
                point.profiles,
                MssqlExecutionProfiles::Unavailable { reason: MssqlExecutionProfilesUnavailable::PlanChanged }
            ));
        }
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(
            source.query_count(),
            if matches!(defect, "guard-plan" | "cache-generation") { 16 - unasked as u32 } else { 14 }
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_reused_worker_tokens_and_unaligned_endpoint_clocks_withhold_attribution_or_refuse() {
    let request = execution_profile_request(true, 0).await;
    for defect in ["creation", "binding", "address", "clock", "database", "generation"] {
        let mut native = replies();
        match defect {
            "clock" => native[8] = Ok(vec![task("2020-01-01T06:00:00.1Z", 1)]),
            "database" => {
                native[7] = Ok(vec![profile(1, 1), replace(&guard(), &[("selected_database_id", Val::Int(8))])])
            }
            "generation" => (),
            _ => {
                let field = match defect {
                    "creation" => "worker_created_ms_ticks",
                    "binding" => "task_bound_ms_ticks",
                    _ => "worker_current_task_address",
                };
                let value = if defect == "address" { Val::Text("00000000000000FF".into()) } else { Val::Int(999) };
                native[8] = Ok(vec![
                    replace(&task("2020-01-01T06:00:00.6Z", 1), &[(field, value)]),
                    task("2020-01-01T06:00:00.6Z", 2),
                ]);
            }
        }
        let (mut source, trace) = open_source(native, &request, Some(1));
        if defect == "generation" {
            trace.change_generation_at(8);
        }
        let described = source.describe().await;
        if matches!(defect, "clock" | "database" | "generation") {
            let error = described.unwrap_err();
            if defect == "generation" {
                assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
            }
            assert!(source.finish().await.is_err());
        } else {
            let description = described.unwrap();
            let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
            assert_eq!(records.len(), 1);
            assert_exported(&description, &records[0]);
            let point = extract_profile_point(&records);
            let evidence = CurrentExecutionProfileEvidence::from_point(point).unwrap();
            assert_eq!(evidence.nodes[0].threads[0].task_context, ExecutionTaskContext::Changed);
            assert!(evidence.nodes[0].threads[0].endpoint_wait.is_none());
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_profile_null_negative_width_duplicate_and_lookahead_have_explicit_outcomes() {
    let base_request = execution_profile_request(true, 0).await;
    for defect in ["null", "negative", "width", "duplicate", "lookahead"] {
        let mut native = replies();
        let row = match defect {
            "null" => replace(&profile(1, 1), &[("row_count", Val::Null)]),
            "negative" => profile(1, -1),
            "width" => replace(&profile(1, 1), &[("row_count", Val::Text("9223372036854775808".into()))]),
            _ => profile(1, 1),
        };
        native[7] = Ok(if defect == "duplicate" {
            vec![row.clone(), row, guard()]
        } else if defect == "lookahead" {
            vec![row, profile(2, 10), profile(3, 20), guard()]
        } else {
            vec![row, profile(2, 10), guard()]
        });
        let mut request = base_request.clone();
        if defect == "lookahead" {
            request.budget.max_snapshot_rows = 4;
        }
        let (mut source, trace) = open_source(native, &request, Some(1));
        let described = source.describe().await;
        if matches!(defect, "width" | "duplicate") {
            assert!(described.is_err(), "{defect}");
            assert!(source.finish().await.is_err());
        } else {
            let description = described.unwrap();
            let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
            assert_eq!(records.len(), 1);
            assert_exported(&description, &records[0]);
            let point = extract_profile_point(&records);
            let evidence = CurrentExecutionProfileEvidence::from_point(point).unwrap();
            if defect == "lookahead" {
                assert!(evidence.profiles_limited);
                assert_eq!(evidence.profile_rows, 2);
            } else {
                assert!(!evidence.nodes[0].rows_returned.uneven());
                assert_eq!(evidence.nodes[0].rows_returned.interpreted, 1);
            }
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_unknown_or_internal_origin_keeps_profiles_without_claiming_relational_input_context() {
    let request = execution_profile_request(true, 0).await;
    for flags in [
        [("engine_internal", Val::Int(0)), ("cloud_internal", Val::Null)],
        [("engine_internal", Val::Null), ("cloud_internal", Val::Int(0))],
        [("engine_internal", Val::Int(1)), ("cloud_internal", Val::Int(0))],
    ] {
        let mut native = replies();
        native[6] = Ok(vec![text_only(&replace(&cache("2020-01-01T06:00:00.2Z", 4), &flags))]);
        native[9] = Ok(vec![text_only(&replace(&cache("2020-01-01T06:00:00.7Z", 4), &flags))]);
        native.remove(12).unwrap();
        let (mut source, trace) = open_source(native, &request, Some(1));
        let description = source.describe().await.unwrap();
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), 1);
        assert_exported(&description, &records[0]);
        let point = extract_profile_point(&records);
        assert!(point.is_valid());
        assert!(matches!(point.profiles, MssqlExecutionProfiles::Observed { .. }));
        assert!(point.relational_inputs.is_none());
        assert!(!CurrentExecutionProfileEvidence::from_point(point).unwrap().has_relational_input_context());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 15);
        assert!(trace.calls().iter().all(|call| !call.sql.contains("sys.dm_exec_plan_attributes")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_module_and_same_request_plan_authenticate_tvp_witness_through_binding() {
    let request = execution_profile_request(true, module_offset()).await;
    let (mut source, trace) = open_source(module_replies(), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    assert_exported(&description, &records[0]);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 16);

    let point = extract_profile_point(&records);
    assert!(point.is_valid());
    let inputs = point.relational_inputs.as_ref().unwrap();
    assert_eq!(inputs.module_parameters.as_ref().unwrap().object_id, 1001);
    let proof = inputs.proof.as_ref().unwrap();
    assert!(execution_relational_inputs_match(proof, point, inputs));
    assert_eq!(proof.bindings.len(), 1);
    assert_eq!(proof.bindings[0].node_id, 0);
    assert_eq!(proof.bindings[0].input.qualified_kind(), RelationalInputKind::TableValuedParameter);
    assert_eq!(proof.bindings[0].input.provenance, RelationalInputProvenance::NativeParameterMetadata);
    let MssqlExecutionProfiles::Observed { operators, .. } = &point.profiles else { panic!() };
    assert_eq!(operators.node(0).unwrap().relational_input, Some(proof.bindings[0].input));
    let encoded = serde_json::to_string(&(&description, &records)).unwrap();
    assert!(!encoded.contains("private-parameter-default"));
    assert!(!encoded.contains("CREATE PROC"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let calls = trace.calls();
    assert!(calls[6].sql.contains(".objectid AS module_object_id"));
    assert_eq!(calls[6].sql, calls[9].sql);
    assert!(calls.iter().all(|call| !call.sql.contains("sys.parameters") && !call.sql.contains("sys.sql_modules")));
}

#[tokio::test]
async fn bound_missing_truncated_foreign_or_changed_header_never_mints_a_tvp_witness() {
    let request = execution_profile_request(true, module_offset()).await;
    for defect in ["missing", "truncated", "foreign", "number", "changed"] {
        let mut native = module_replies();
        let values = match defect {
            "missing" => vec![("statement", Val::Null), ("statement_bytes", Val::Null)],
            "truncated" => vec![
                ("text_prefix", Val::Text("CREATE PROC dbo.consume @Rows dbo.RowsType READONLY".into())),
                ("text_complete", Val::Bool(false)),
            ],
            "foreign" => vec![("module_database_id", Val::Int(8))],
            "number" => vec![("module_number", Val::Int(2))],
            _ => vec![("module_object_id", Val::Int(1002))],
        };
        native[9] = Ok(vec![replace(&text_only(&module_cache("2020-01-01T06:00:00.7Z")), &values)]);
        // A text that got shorter is another one, so nobody asks for its runs.
        let unasked = match defect {
            "changed" => 0,
            "truncated" => 2,
            _ => 1,
        };
        native.drain(13 - unasked..13);
        let (mut source, trace) = open_source(native, &request, Some(1));
        let described = source.describe().await;
        if defect == "changed" {
            assert_eq!(CollectionStop::from_error(&described.unwrap_err()), CollectionStop::SourceChanged);
            assert!(source.finish().await.is_err());
        } else {
            let description = described.unwrap();
            let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
            assert_eq!(records.len(), 1);
            assert_exported(&description, &records[0]);
            let point = extract_profile_point(&records);
            assert!(point.relational_inputs.is_none(), "{defect}");
            assert!(!CurrentExecutionProfileEvidence::from_point(point).unwrap().has_relational_input_context());
            if let MssqlExecutionProfiles::Observed { operators, .. } = &point.profiles {
                assert!(
                    operators
                        .node(0)
                        .and_then(|node| node.relational_input)
                        .is_none_or(|input| input.qualified_kind() != RelationalInputKind::TableValuedParameter)
                );
            }
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_plan_sql_verification_failure_or_unconfirmed_shutdown_stops_before_final_work() {
    let request = execution_profile_request(true, module_offset()).await;
    for defect in ["changed-token", "missing-token", "cancelled", "timed-out", "unconfirmed"] {
        let mut native = module_replies();
        native[12] = match defect {
            "changed-token" => Ok(vec![NativeRow::of(&[
                ("plan_handle", Val::Text("0xCCDD".into())),
                ("sql_handle", Val::Text("0xEEFF".into())),
            ])]),
            "missing-token" => Ok(vec![]),
            "cancelled" => Err(ScriptError::Stopped(CollectionStop::Cancelled)),
            "timed-out" => Err(ScriptError::Stopped(CollectionStop::TimedOut)),
            _ => Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed)),
        };
        let (mut source, trace) = open_source(native, &request, Some(1));
        if defect == "unconfirmed" {
            trace.unconfirmed_shutdown();
        }
        let error = source.describe().await.unwrap_err();
        if defect == "changed-token" {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        }
        assert_eq!(source.query_count(), 13);
        assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(
            source.close().await,
            if defect == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
        );
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn bound_ordinary_current_work_never_requests_module_columns_or_profile_verification() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, Box::new(focus)),
        budget: CollectionBudget::default(),
    };
    let (mut source, trace) = open_source(current::replies(), &request, Some(1));
    let _description = source.describe().await.unwrap();
    let _records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    assert!(
        trace
            .calls()
            .iter()
            .all(|call| !call.sql.contains("module_object_id") && !call.sql.contains("sys.dm_exec_plan_attributes"))
    );
}

#[test]
fn bound_execution_profile_output_stays_bounded() {
    assert!(std::mem::size_of::<culprit_model::error::Result<Box<MssqlCurrentExecutionProfilePoint>>>() <= 4096);
}

async fn source_focus_result(origin: StatementOrigin, defect: Option<&str>) -> Result<Option<SourceReadFocus>> {
    let roster = culprit_portable_roster::builtin_roster();
    let (basis_source, basis, request) = census_request_focus(true, 0, Some("CXCONSUMER")).await;
    let mut prior_work = current::replies();
    for (index, response) in prior_work.iter_mut().enumerate() {
        let clock = match index {
            0..=2 => "2020-01-01T05:59:59.1Z",
            3 => "2020-01-01T05:59:59.2Z",
            4 => "2020-01-01T05:59:59.3Z",
            5 => "2020-01-01T05:59:59.4Z",
            6 => "2020-01-01T05:59:59.5Z",
            _ => "2020-01-01T05:59:59.9Z",
        };
        if let Ok(rows) = response {
            for row in rows {
                *row = replace(row, &[("observed_at", Val::Text(clock.into()))]);
                if matches!(index, 4 | 5) {
                    let prefix = match origin {
                        StatementOrigin::Culprit => format!("/* culprit */ {}", current::SQL),
                        StatementOrigin::CulpritMonitoring => {
                            format!("/* culprit */ /* culprit:monitor */ {}", current::SQL)
                        }
                        _ => current::SQL.into(),
                    };
                    *row = replace(
                        row,
                        &[
                            (
                                "engine_internal",
                                if origin == StatementOrigin::Unknown {
                                    Val::Null
                                } else {
                                    Val::Int(i64::from(origin == StatementOrigin::EngineInternal))
                                },
                            ),
                            ("cloud_internal", Val::Int(0)),
                            ("source_text_bytes", Val::Int((prefix.encode_utf16().count() * 2) as i64)),
                            ("text_prefix", Val::Text(prefix)),
                        ],
                    );
                }
            }
        }
    }
    let capture_request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(
            SnapshotDataset::CurrentRequestWork,
            Box::new(request.clone()),
        ),
        budget: CollectionBudget::default(),
    };
    let (mut source, trace) = open_source(prior_work, &capture_request, Some(1));
    let mut description = source.describe().await.unwrap();
    let mut records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 11, "pure nomination performs no additional source dispatch");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let work_capture = CaptureIdentity {
        observation_id: "controlled-parallel-work".into(),
        revision: Some(CaptureRevision {
            outbox_id: "controlled-parallel-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        }),
    };
    let mut record = records.remove(0);
    if defect == Some("partial") {
        let SourceObservation::Snapshot {
            snapshot, header: Some(SnapshotCaptureHeader::FocusedRequest { .. }), ..
        } = &mut description.observation
        else {
            panic!()
        };
        snapshot.sources = vec![StateSourceCoverage::observed(description.source.clone(), 1, false)];
    }
    if defect == Some("missing-plan") {
        let TelemetryRecord::Operational(Observation {
            body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CurrentRequestWork(point))),
            ..
        }) = &mut record
        else {
            panic!()
        };
        point.work.current_plan =
            MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::NotObserved };
    }
    if defect == Some("foreign-member") {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut description.partition else { panic!() };
        member.native.id = "different-native-member".into();
    }
    let work = ExportedRecord::new_in(
        &description,
        &work_capture,
        record,
        roster.require(&description.target.engine()).unwrap(),
    )?;
    let mut observation =
        DiagnosticEvidenceRef::from_export(&description, &digest(b"controlled-parallel-work-manifest"), &work, 0)
            .unwrap();
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CurrentRequestWork(point))),
        ..
    }) = &work.record
    else {
        panic!()
    };
    let native = &point.work;
    if let MssqlCurrentRequestPlan::Observed { context, .. } = &native.current_plan {
        assert_eq!(context.origin, origin);
    } else {
        assert_eq!(defect, Some("missing-plan"));
    }
    let mut episode = DiagnosticEpisode::start(
        basis_source.diagnostic_scope().unwrap(),
        DiagnosticSignal::Activity {
            key: request.original.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse(&request.original_observed_at).unwrap(),
        request.parent.clone(),
    )
    .unwrap();
    if defect == Some("foreign-receipt") {
        observation.payload_sha256 = digest(b"foreign-source-body").into();
    }
    episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: observation.clone() });
    let candidate = SourceReadFocus {
        basis: Box::new(request.parent.clone()),
        target: request.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        prerequisite: SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(
            CurrentExecutionPrerequisite {
                observation: Box::new(observation.clone()),
                request: Box::new(request),
                observed_until: description.observation.snapshot().unwrap().observed_until.clone(),
                exchange_wait: Some(MssqlParallelExchangeWait::Consumer),
            },
        )),
    };
    assert!(candidate.is_valid());
    assert_eq!(
        candidate.matches_prerequisite_input(
            &basis_source,
            &basis,
            &description,
            &[culprit_core::telemetry::DiagnosticOriginalRow { reference: &observation, record: &work.record }]
        ),
        defect.is_none() && matches!(origin, StatementOrigin::Application | StatementOrigin::Unknown),
        "replay must apply the same current-work and origin checks as nomination"
    );
    SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &episode,
        &description,
        &observation,
        &work,
    )
}

#[tokio::test]
async fn real_current_work_decoder_nominates_ad_hoc_requests_without_classifying_cache_or_tvp_origin() {
    for origin in [StatementOrigin::Application, StatementOrigin::Unknown] {
        let focus = source_focus_result(origin, None).await.unwrap().unwrap();
        assert_eq!(focus.question, SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile));
        assert!(focus.is_valid());
        assert!(matches!(
            focus.prerequisite,
            SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(_))
        ));
    }
    for origin in [StatementOrigin::EngineInternal, StatementOrigin::Culprit, StatementOrigin::CulpritMonitoring] {
        assert!(source_focus_result(origin, None).await.unwrap().is_none(), "{origin:?}");
    }
}

#[tokio::test]
async fn incomplete_missing_plan_and_foreign_receipts_cannot_nominate_from_an_otherwise_exact_ad_hoc_request() {
    for defect in ["partial", "missing-plan"] {
        assert!(source_focus_result(StatementOrigin::Unknown, Some(defect)).await.unwrap().is_none(), "{defect}");
    }
    for defect in ["foreign-receipt", "foreign-member"] {
        let error = source_focus_result(StatementOrigin::Unknown, Some(defect)).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{defect}");
    }
}

#[tokio::test]
async fn stricter_total_caller_cannot_spend_setup_allowance_on_final_identity_or_expand_declared_profile() {
    let mut request = execution_profile_request(true, 0).await;
    request.budget.max_queries = 16;
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 15);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let budget = capture_budgets::bounded("mssql.current-execution-profile", &CollectionBudget::upper_limits());
    assert_eq!(
        (budget.max_queries, budget.max_snapshot_rows, budget.statement_timeout_ms, budget.total_timeout_ms),
        (17, 1024, 1000, 5000)
    );
}

#[tokio::test]
async fn unknown_original_role_scope_and_foreign_question_refuse_before_any_native_work() {
    let base = execution_profile_request(true, 0).await;
    for defect in ["role", "scope", "question"] {
        let mut request = base.clone();
        let CollectionSelection::SourceRead { focus, .. } = &mut request.selection else { panic!() };
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(
            CurrentExecutionPrerequisite { request: participant, .. },
        )) = &mut focus.prerequisite
        else {
            panic!()
        };
        match defect {
            "role" => participant.database_writable = None,
            "scope" => participant.partition = SourcePartition::Target,
            _ => focus.question = SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
        };
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
        assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err(), "{defect}");
        assert!(trace.calls().is_empty());
        assert_eq!(trace.close_count(), 0);
    }
}

#[tokio::test]
async fn profile_disagrees_with_a_different_execution_role_or_native_epoch_before_opening_a_reader() {
    let selected = execution_profile_request(true, 0).await;
    <NativeExecutionFocus as crate::mssql::captures::CaptureBinding>::prepare(&selected).unwrap();
    for change_role in [true, false] {
        let mut request = selected.clone();
        let CollectionSelection::SourceRead { execution, .. } = &mut request.selection else { panic!() };
        let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!() };
        if change_role {
            scope.database_writable = scope.database_writable.map(|writable| !writable);
        } else {
            let SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition else { panic!() };
            *epoch = Some(digest(b"another engine start"));
        }
        assert!(scope.is_valid());
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
        assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err());
        assert!(trace.calls().is_empty());
        assert_eq!(trace.close_count(), 0);
    }
}
