//! Composed SQL Server current-request-work tests routed through `MssqlBinding`.

use culprit_core::telemetry::SnapshotInput;
use culprit_model::Counter;
use culprit_mssql::request_work::original::{MssqlCurrentRequestPlan, MssqlCurrentRequestWorkObservation};

use super::*;
use culprit_core::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    error_detail::CollectionStop,
    identity::{FocusedRequestBinding, FocusedRequestMembership},
};
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode},
};
use culprit_mssql_provider::capture_budgets;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

pub(super) const SQL: &str = "SELECT id FROM dbo.items WHERE secret='private-current-request-secret'";
pub(super) const XML: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM dbo.items WHERE secret='private-current-request-secret'" /></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub(super) fn point(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text(at.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("checked_session_id", Val::Int(42)),
        ("checked_session_generation", Val::Text("2020-01-01T04:00:00.0030000".into())),
        ("checked_request_id", Val::Int(0)),
        ("checked_request_generation", Val::Text("2020-01-01T05:59:00.0030000".into())),
        ("checked_sql_handle", Val::Text("AABB".into())),
        ("checked_begin", Val::Int(0)),
        ("checked_end", Val::Int(-1)),
        ("checked_database_id", Val::Int(7)),
        ("checked_plan_handle", Val::Text("CCDD".into())),
        ("checked_query_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_plan_hash", Val::Text("0123456789ABCDEF".into())),
        ("checked_wait_type", Val::Null),
        ("checked_wait_resource", Val::Null),
        ("work_database_id", Val::Int(7)),
        ("work_elapsed_ms", Val::Int(60_000)),
        ("work_cpu_ms", Val::Int(3_200)),
        ("work_reads", Val::Int(9_007_199_254_740_993)),
        ("work_writes", Val::Int(0)),
        ("work_logical_reads", Val::Null),
        ("work_rows_returned", Val::Int(42)),
    ])
}

pub(super) fn cache(at: &str, generation: i64) -> NativeRow {
    NativeRow::of(&[
        ("ordinal", Val::Int(0)),
        ("observed_at", Val::Text(at.into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("plan_handle", Val::Text("0xCCDD".into())),
        ("sql_handle", Val::Text("0xAABB".into())),
        ("statement_start_offset", Val::Int(0)),
        ("statement_end_offset", Val::Int(-1)),
        ("creation_time", Val::Text("2020-01-01T05:59:00.003".into())),
        ("plan_generation_num", Val::Int(generation)),
        ("database_id", Val::Int(7)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("source_text_bytes", Val::Int((SQL.encode_utf16().count() * 2) as i64)),
        ("text_complete", Val::Bool(true)),
        ("text_prefix", Val::Text(SQL.into())),
        ("engine_internal", Val::Int(0)),
        ("cloud_internal", Val::Int(0)),
        ("statement_bytes", Val::Int((SQL.encode_utf16().count() * 2) as i64)),
        ("statement", Val::Text(SQL.into())),
        ("plan_bytes", Val::Int((XML.encode_utf16().count() * 2) as i64)),
        ("plan", Val::Text(XML.into())),
        ("encrypted", Val::Bool(false)),
    ])
}

pub(super) fn replies() -> Replies {
    vec![
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z", Some("READ_WRITE"))]),
        Ok(vec![point("2020-01-01T06:00:00.1Z")]),
        Ok(vec![cache("2020-01-01T06:00:00.2Z", 4)]),
        Ok(vec![cache("2020-01-01T06:00:00.3Z", 4)]),
        Ok(vec![point("2020-01-01T06:00:00.4Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_WRITE"))]),
    ]
}

fn work_request(focus: ActivityRequestFocus) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, Box::new(focus)),
        budget: CollectionBudget::default(),
    }
}

fn extract_work_point(records: &[TelemetryRecord]) -> &MssqlCurrentRequestWorkObservation {
    let TelemetryRecord::Operational(Observation {
        body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CurrentRequestWork(point))),
        ..
    }) = &records[0]
    else {
        panic!("expected CurrentRequestWork operational observation")
    };
    point
}

fn assert_exported(description: &CollectionDescription, record: &TelemetryRecord) {
    let capture = CaptureIdentity {
        observation_id: "scripted-current-work".into(),
        revision: Some(CaptureRevision {
            outbox_id: "scripted-current-work-outbox".into(),
            owner_epoch: "1".into(),
            sequence: "2".into(),
        }),
    };
    let engine = culprit_portable_roster::builtin_roster().require(&description.target.engine()).unwrap();
    let exported = ExportedRecord::new_in(description, &capture, record.clone(), engine).unwrap();
    assert_eq!(exported.capture, capture);
}

#[tokio::test]
async fn bound_current_request_work_keeps_exact_owners_clocks_and_redaction_through_binding() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    let request = work_request(focus);
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
    assert_eq!(records.len(), 1);
    assert_exported(&description, &records[0]);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 10);

    let (profile, snapshot, result) = description.observation.current_request_work_result().unwrap();
    assert_eq!(profile, CurrentRequestWorkProfile::MssqlRequest);
    assert_eq!(result.binding, FocusedRequestBinding::Matched);
    assert_eq!(result.membership, FocusedRequestMembership::Observed);
    assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Collected);

    let point = extract_work_point(&records);
    assert_eq!(point.work.reads, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(point.work.logical_reads, None);
    let MssqlCurrentRequestPlan::Observed { context, observed_from, observed_until, plan } = &point.work.current_plan
    else {
        panic!("expected observed current request plan")
    };
    assert_eq!(context.identity.plan_generation, "4");
    assert_ne!(observed_from, observed_until);
    assert!(plan.is_available());
    assert!(!serde_json::to_string(&(&description, &records)).unwrap().contains("private-current-request-secret"));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);

    let calls = trace.calls();
    assert_eq!(calls.iter().filter(|call| call.sql.contains("FROM sys.dm_exec_query_stats stats")).count(), 2);
    assert!(calls.iter().all(|call| !call.sql.contains("total_worker_time")
        && !call.sql.contains("execution_count")
        && !call.sql.contains("sys.dm_exec_query_profiles")));
}

#[tokio::test]
async fn bound_missing_or_reused_current_actor_never_proves_outcome_or_attributes_work() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    for defect in ["missing", "login", "request", "statement"] {
        let mut rows = replies();
        let changes = match defect {
            "missing" => vec![
                ("checked_session_id", Val::Null),
                ("checked_request_id", Val::Null),
                ("work_database_id", Val::Null),
            ],
            "login" => vec![("checked_session_generation", Val::Text("2020-01-01T04:00:01.0030000".into()))],
            "request" => vec![("checked_request_generation", Val::Text("2020-01-01T05:59:01.0030000".into()))],
            _ => vec![("checked_sql_handle", Val::Text("EEFF".into()))],
        };
        rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &changes)]);
        rows.drain(4..7);
        let request = work_request(focus.clone());
        let (mut source, trace) = open_source(rows, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert!(records.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        let (_, snapshot, result) = description.observation.current_request_work_result().unwrap();
        assert_eq!(result.membership, FocusedRequestMembership::NotObserved);
        assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        if defect == "missing" {
            assert_eq!(result.binding, FocusedRequestBinding::Matched);
        } else {
            assert_eq!(result.binding, FocusedRequestBinding::ParticipantChanged);
        }
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }

    let mut rows = replies();
    rows[6] = Ok(vec![replace(
        &point("2020-01-01T06:00:00.4Z"),
        &[("checked_request_id", Val::Null), ("work_database_id", Val::Null)],
    )]);
    let request = work_request(focus);
    let (mut source, trace) = open_source(rows, &request, Some(1));
    let description = source.describe().await.unwrap();
    assert!(description.matches_request(&request).is_ok());
    let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
    assert!(records.is_empty());
    let (_, _, result) = description.observation.current_request_work_result().unwrap();
    assert_eq!(result.membership, FocusedRequestMembership::NotObserved);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn bound_cache_change_or_unavailability_preserves_request_counters() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    for defect in
        ["generation", "plan", "missing", "foreign-compilation-db", "no-plan-token", "ambiguous", "payload-unavailable"]
    {
        let mut rows = replies();
        match defect {
            "generation" => rows[5] = Ok(vec![cache("2020-01-01T06:00:00.3Z", 5)]),
            "plan" => {
                rows[6] = Ok(vec![replace(
                    &point("2020-01-01T06:00:00.4Z"),
                    &[("checked_plan_handle", Val::Text("EEEE".into()))],
                )])
            }
            "missing" => {
                for index in [4, 5] {
                    let Ok(native) = &mut rows[index] else { panic!() };
                    native[0] = replace(&native[0], &[("plan_generation_num", Val::Null), ("database_id", Val::Null)]);
                }
            }
            "no-plan-token" => {
                rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &[("checked_plan_handle", Val::Null)])]);
                rows[6] = Ok(vec![replace(&point("2020-01-01T06:00:00.4Z"), &[("checked_plan_handle", Val::Null)])]);
                rows.drain(4..6);
            }
            "foreign-compilation-db" => {
                for index in [4, 5] {
                    let Ok(native) = &mut rows[index] else { panic!() };
                    native[0] = replace(&native[0], &[("database_id", Val::Int(8))]);
                }
            }
            "ambiguous" => {
                rows[4] = Ok(vec![cache("2020-01-01T06:00:00.2Z", 4), cache("2020-01-01T06:00:00.2Z", 5)]);
                rows.remove(5).unwrap();
            }
            _ => {
                for index in [4, 5] {
                    let Ok(native) = &mut rows[index] else { panic!() };
                    native[0] = replace(
                        &native[0],
                        &[
                            ("statement_bytes", Val::Null),
                            ("statement", Val::Null),
                            ("plan_bytes", Val::Null),
                            ("plan", Val::Null),
                        ],
                    );
                }
            }
        }
        let request = work_request(focus.clone());
        let (mut source, trace) = open_source(rows, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        let records = drain(&mut *source, TelemetryStream::OperationalSamples).await;
        assert_eq!(records.len(), 1);
        assert_exported(&description, &records[0]);
        let work_point = extract_work_point(&records);
        assert_eq!(work_point.work.reads, Some(Counter::new(9_007_199_254_740_993)));
        if defect == "payload-unavailable" {
            assert!(!work_point.statement.is_available());
            assert!(matches!(
                &work_point.work.current_plan,
                MssqlCurrentRequestPlan::Observed { plan, .. } if !plan.is_available()
            ));
        } else {
            assert!(matches!(work_point.work.current_plan, MssqlCurrentRequestPlan::Unavailable { .. }), "{defect}");
        }
        let (_, _, result) = description.observation.current_request_work_result().unwrap();
        assert_eq!(result.binding, FocusedRequestBinding::Matched);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
        assert_eq!(
            source.query_count(),
            if defect == "no-plan-token" {
                8
            } else if defect == "ambiguous" {
                9
            } else {
                10
            }
        );
    }
}

#[tokio::test]
async fn bound_role_member_process_database_clock_or_generation_conflicts_never_publish() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    for defect in ["frame-role", "payload-role", "final-role", "member", "process", "database", "frame-db", "clock"] {
        let mut rows = replies();
        match defect {
            "frame-role" => {
                rows[3] = Ok(vec![replace(
                    &point("2020-01-01T06:00:00.1Z"),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "payload-role" => {
                rows[4] = Ok(vec![replace(
                    &cache("2020-01-01T06:00:00.2Z", 4),
                    &[("updateability", Val::Text("READ_ONLY".into()))],
                )])
            }
            "final-role" => rows[9] = Ok(vec![authority("2020-01-01T06:00:01Z", Some("READ_ONLY"))]),
            "member" => {
                rows[7] = Ok(vec![replace(
                    &instance_metadata(),
                    &[
                        ("machine_name", Val::Text("other-machine".into())),
                        ("server_name", Val::Text("other-machine\\NATIVE".into())),
                    ],
                )])
            }
            "process" => rows[8] = Ok(vec![instance_epoch(101)]),
            "frame-db" => {
                rows[3] = Ok(vec![replace(&point("2020-01-01T06:00:00.1Z"), &[("work_database_id", Val::Int(8))])])
            }
            "database" => {
                rows[9] = Ok(vec![replace(
                    &authority("2020-01-01T06:00:01Z", Some("READ_WRITE")),
                    &[("database_guid", Val::Text("foreign".into()))],
                )])
            }
            _ => rows[5] = Ok(vec![cache("2020-01-01T05:59:59Z", 4)]),
        }
        let request = work_request(focus.clone());
        let (mut source, trace) = open_source(rows, &request, Some(1));
        assert!(source.describe().await.is_err(), "{defect}");
        let count = source.query_count();
        assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), count);
        assert_eq!(trace.close_count(), 1);
    }

    let request = work_request(focus);
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    trace.change_generation_at(7);
    let error = source.describe().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    let count = source.query_count();
    assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), count);
    assert_eq!(trace.close_count(), 1);
}

#[test]
fn bound_current_request_work_output_stays_bounded() {
    const MAX_REQUEST_CAPTURE_OUTPUT_BYTES: usize = 4 * 1024;
    let output_bytes = std::mem::size_of::<culprit_model::error::Result<CurrentRequestWorkSnapshot>>();
    assert!(output_bytes <= MAX_REQUEST_CAPTURE_OUTPUT_BYTES, "actual request output: {output_bytes} bytes");
}

#[tokio::test]
async fn actual_frozen_source_pages_and_finish_reuse_the_same_held_native_reader_on_writable_and_readable_roles() {
    for writable in [true, false] {
        let (_, _, focus) = census_request_focus(writable, 0, None).await;
        let mut request = work_request(focus);
        request.budget.max_queries = 11;
        let mut rows = replies();
        for batch in rows.iter_mut().flatten() {
            for row in batch {
                *row = replace(
                    row,
                    &[("updateability", Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()))],
                );
            }
        }
        let (mut source, trace) = open_source(rows, &request, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&request).is_ok());
        assert_eq!(drain(&mut *source, TelemetryStream::OperationalSamples).await.len(), 1);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 10);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn strict_total_caller_cannot_spend_the_reserved_setup_slot_on_final_identity_work() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    let mut request = work_request(focus);
    request.budget.max_queries = 10;
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 9);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let budget = capture_budgets::bounded("mssql.current-request-work", &CollectionBudget::upper_limits());
    assert_eq!(
        (budget.max_queries, budget.max_snapshot_rows, budget.statement_timeout_ms, budget.total_timeout_ms),
        (11, 1, 1000, 5000)
    );
}

#[tokio::test]
async fn cancellation_failure_and_unconfirmed_close_keep_the_original_owner_and_dispatch_no_retry() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
        let request = work_request(focus.clone());
        let mut rows = replies();
        rows[4] = Err(ScriptError::Stopped(stop));
        let (mut source, trace) = open_source(rows, &request, Some(1));
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        let count = source.query_count();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), count);
        assert_eq!(trace.close_count(), 1);
    }
    let request = work_request(focus);
    let (mut source, trace) = open_source(replies(), &request, Some(1));
    trace.pause_on_query(4);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.describe()).await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.finish().await.is_err());
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn unknown_original_scope_or_role_refuses_before_reader_work_and_declared_recipe_stays_unqualified() {
    let (_, _, base_focus) = census_request_focus(true, 0, None).await;
    for unknown in ["role", "scope"] {
        let mut request = work_request(base_focus.clone());
        let CollectionSelection::Snapshot {
            input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
            ..
        } = &mut request.selection
        else {
            panic!()
        };
        if unknown == "role" {
            focus.database_writable = None;
        } else {
            focus.partition = SourcePartition::Target;
        }
        let (driver, trace) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
        assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&request)).is_err(), "{unknown}");
        assert!(trace.calls().is_empty());
        assert_eq!(trace.close_count(), 0);
    }
}

#[tokio::test]
async fn cache_native_error_stops_before_a_retired_owner_can_require_replacement_setup_or_publish() {
    let (_, _, focus) = census_request_focus(true, 0, None).await;
    for cache_endpoint in [4, 5] {
        for code in [ErrorCode::PermissionDenied, ErrorCode::QueryFailed, ErrorCode::Unsupported] {
            let request = work_request(focus.clone());
            let mut rows = replies();
            rows[cache_endpoint] = Err(ScriptError::Source(Error::new(code, "controlled native cache failure")));
            let (mut source, trace) = open_source(rows, &request, Some(1));
            assert_eq!(source.describe().await.unwrap_err().code, code);
            let expected_reads = cache_endpoint as u32 + 1;
            assert_eq!(source.query_count(), expected_reads);
            assert!(trace.calls().last().unwrap().sql.contains("FROM sys.dm_exec_query_stats stats"));
            assert!(source.read_page(TelemetryStream::OperationalSamples, None).await.is_err());
            assert!(source.finish().await.is_err());
            assert!(source.describe().await.is_err());
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
            assert_eq!(trace.close_count(), 1);
            assert_eq!(source.query_count(), expected_reads);
            assert_eq!(trace.calls().len(), expected_reads as usize);
        }
    }
}
