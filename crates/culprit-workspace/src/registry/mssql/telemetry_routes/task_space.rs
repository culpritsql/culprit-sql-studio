//! Composed SQL Server task-space snapshot and temporary-space-contributors tests driven through the installed binding.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::*;
use culprit_core::facts::{EngineFact, MssqlFact};
use culprit_model::{
    CaptureIdentity, CaptureRevision,
    coverage::SourceState,
    error::ErrorCode,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, DiagnosticEvidenceRef, SourcePartition, SourceShutdown, TelemetryStream,
};

const MAX_BOXED_QUERIES: u32 = 13;
const MAX_AZURE_QUERIES: u32 = 8;

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::TaskSpace,
        ))),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    }
}

fn platform(edition: i64, major: i64) -> NativeRow {
    replace(&instance_metadata(), &[("edition", Val::Int(edition)), ("major", Val::Int(major))])
}

fn authority(edition: i64, major: i64) -> NativeRow {
    let row = database_context(edition);
    let mut fields: Vec<(String, Val)> = row.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect();
    fields.push(("task_space_permission".into(), Val::Int(1)));
    let refs: Vec<(&str, Val)> = fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect();
    replace(&NativeRow::of(&refs), &[("major", Val::Int(major))])
}

fn task(execution: i64) -> NativeRow {
    let base = activity_metadata_row(42);
    let mut fields: Vec<(String, Val)> = base.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect();
    fields.extend([
        ("task_session_id".into(), Val::Int(42)),
        ("task_request_id".into(), Val::Int(0)),
        ("task_execution_context_id".into(), Val::Int(execution)),
        ("task_database_id".into(), Val::Int(2)),
        ("user_allocated_pages".into(), Val::Int(i64::MAX)),
        ("user_deallocated_pages".into(), Val::Int(0)),
        ("internal_allocated_pages".into(), Val::Null),
        ("internal_deallocated_pages".into(), Val::Int(9_007_199_254_740_993)),
    ]);
    let refs: Vec<(&str, Val)> = fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect();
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

fn frame(edition: i64, major: i64) -> Vec<NativeRow> {
    [task(0), task(1)]
        .into_iter()
        .map(|row| replace(&row, &[("edition", Val::Int(edition)), ("major", Val::Int(major))]))
        .collect()
}

fn replies(edition: i64, major: i64) -> Replies {
    let owner = || {
        if edition == 5 {
            vec![Ok(vec![authority(edition, major)])]
        } else {
            vec![Ok(vec![platform(edition, major)]), Ok(vec![instance_epoch(100)]), Ok(vec![authority(edition, major)])]
        }
    };
    let check = participant(0, &task(0));
    let mut rows = vec![Ok(vec![platform(edition, major)])];
    if edition != 5 {
        rows.clear();
    }
    rows.extend(owner());
    rows.extend([
        Ok(frame(edition, major)),
        Ok(vec![check.clone()]),
        Ok(vec![details(42, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
    ]);
    rows.extend(owner());
    rows.extend(owner());
    rows
}

fn with_native_role(mut rows: Replies, role: Option<&str>) -> Replies {
    for rows in rows.iter_mut().flatten() {
        for row in rows {
            *row = replace(row, &[("updateability", role.map(|role| Val::Text(role.into())).unwrap_or(Val::Null))]);
        }
    }
    rows
}

async fn question_request(writable: bool) -> CollectionRequest {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let owner = replace(
        &database_context(3),
        &[("updateability", Val::Text(role.into())), ("observed_at", Val::Text("2020-01-01T06:00:00Z".into()))],
    );
    let open_tx = NativeRow::of(&[
        ("confirmed", Val::Int(1)),
        ("session_id", Val::Text("42".into())),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("transaction_id", Val::Text("9007199254740993".into())),
        ("transaction_generation", Val::Text("2020-01-01T07:58:30.1533333".into())),
        ("native_observed_at", Val::Text("2020-01-01T08:00:00.1533333".into())),
        ("program_name", Val::Null),
        ("status", Val::Text("running".into())),
        ("log_record_count", Val::Int(0)),
        ("log_bytes_used", Val::Int(0)),
        ("begin_lsn", Val::Null),
        ("row_version_participant", Val::Int(1)),
        ("snapshot_isolation", Val::Int(1)),
        ("transaction_sequence_number", Val::Int(9_007_199_254_740_993)),
        ("versioning_age_seconds", Val::Int(30)),
    ]);
    let version_store =
        NativeRow::of(&[("native_rows", Val::Int(1)), ("known_rows", Val::Int(1)), ("reserved_space_kb", Val::Int(0))]);
    let pvs_layout = NativeRow::of(&[
        ("edition", Val::Int(3)),
        ("major", Val::Int(16)),
        ("native_view", Val::Int(1)),
        ("adr_column", Val::Int(1)),
    ]);
    let clock = NativeRow::of(&[
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("metadata_visibility", Val::Int(1)),
    ]);
    let cleanup_req = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Cleanup),
        budget: CollectionBudget { page_rows: 1, ..Default::default() },
    };
    let (mut src, _) = source(
        vec![
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![owner.clone()]),
            Ok(vec![open_tx]),
            Ok(vec![version_store]),
            Ok(vec![pvs_layout]),
            Ok(vec![NativeRow::of(&[("adr", Val::Int(0))])]),
            Ok(vec![clock]),
            Ok(vec![instance_metadata()]),
            Ok(vec![instance_epoch(100)]),
            Ok(vec![owner]),
        ],
        &cleanup_req,
        Some(1),
    );
    let description = src.describe().await.unwrap();
    let records = drain_stream(src.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(src.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(src.close().await, SourceShutdown::Quiescent);
    let execution = description.snapshot_read_context().unwrap();
    let capture = CaptureIdentity {
        observation_id: "original-cleanup".into(),
        revision: Some(CaptureRevision {
            outbox_id: "task-question-fixture".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let roster = culprit_portable_roster::builtin_roster();
    let horizon = records
        .into_iter()
        .find(|record| {
            matches!(
                record,
                TelemetryRecord::Operational(Observation {
                    body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(_))),
                    ..
                })
            )
        })
        .unwrap();
    let row =
        ExportedRecord::new_in(&description, &capture, horizon, roster.require(&description.target.engine()).unwrap())
            .unwrap();
    let basis =
        DiagnosticEvidenceRef::from_export(&description, &digest(b"original-cleanup-manifest"), &row, 0).unwrap();
    let focus = SourceReadFocus {
        basis: Box::new(basis),
        target: description.target.clone(),
        question: SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
        prerequisite: match DiagnosticOriginalCondition::from_record(&description, &row.record).unwrap() {
            DiagnosticOriginalCondition::Mssql(MssqlOriginalCondition::CleanupBoundary { session, transaction }) => {
                SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCleanupBoundary { session, transaction })
            }
            _ => panic!("expected cleanup boundary condition"),
        },
    };
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead {
            focus: Box::new(focus),
            execution: Box::new(
                SourceReadExecutionScope::from_context(
                    SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
                    &execution,
                )
                .unwrap(),
            ),
        },
        budget: request().budget,
    }
}

pub(super) async fn question() -> (&'static str, CollectionRequest, Replies) {
    ("mssql.task-space", question_request(true).await, with_native_role(replies(3, 16), Some("READ_WRITE")))
}

pub(super) async fn task_space_reader(as_question: bool) -> Box<TelemetrySource> {
    let request = if as_question { question_request(true).await } else { request() };
    source(with_native_role(replies(3, 16), Some("READ_WRITE")), &request, Some(1)).0
}

#[tokio::test]
async fn boxed_factory_pages_reuse_the_shared_native_owner_without_global_database_authority() {
    let req = request();
    let (mut source, trace) = source(replies(3, 16), &req, Some(1));
    let description = source.describe().await.unwrap();
    assert!(
        matches!(&description.partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member.kind == SharedResourceKind::Instance)
    );
    assert!(description.target.database().unwrap().incarnation.is_none());
    assert_eq!(source.query_count(), 10);
    let rows = drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    for (idx, row) in rows.iter().enumerate() {
        let exported = export_roundtrip(&description, &format!("task-space-{idx}"), row.clone());
        assert!(matches!(
            exported.record,
            TelemetryRecord::Operational(Observation {
                body: ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(_))),
                ..
            })
        ));
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), MAX_BOXED_QUERIES);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let queries = trace_sql(&trace);
    assert!(queries.iter().all(|sql| !sql.contains("sys.dm_user_db_resource_governance")));
    for index in [2, 9, 12] {
        assert!(queries[index].contains("sys.database_recovery_status"));
        assert!(queries[index].contains(" AS task_space_permission"));
    }
}

#[tokio::test]
async fn azure_factory_retains_native_identity_and_primary_admission_before_task_inventory() {
    for role in [Some("READ_WRITE"), Some("READ_ONLY"), None] {
        let mut rows = replies(5, 12);
        rows[1] = Ok(vec![replace(
            &authority(5, 12),
            &[("updateability", role.map(|role| Val::Text(role.into())).unwrap_or(Val::Null))],
        )]);
        let (mut source, trace) = source(rows, &request(), Some(1));
        let description = source.describe().await;
        if role == Some("READ_WRITE") {
            let description = description.unwrap();
            assert_eq!(description.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
            assert!(description.partition.is_qualified());
            assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), MAX_AZURE_QUERIES);
            let queries = trace_sql(&trace);
            for index in [1, 6, 7] {
                assert!(queries[index].contains("sys.dm_user_db_resource_governance"));
                assert!(queries[index].contains(" AS task_space_permission"));
                assert!(!queries[index].contains("sys.database_recovery_status"));
            }
        } else {
            assert!(description.is_err());
            assert_eq!(source.query_count(), 2);
            assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn unsupported_native_profiles_permissions_and_missing_socket_proof_refuse_before_task_inventory() {
    for (edition, major) in [(3, 15), (8, 16), (6, 16)] {
        let (mut source, trace) = source(replies(edition, major), &request(), Some(1));
        assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
        assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies(3, 16);
    rows[2] = Ok(vec![replace(&authority(3, 16), &[("task_space_permission", Val::Int(0))])]);
    let (mut denied, trace) = source(rows, &request(), Some(1));
    assert_eq!(denied.describe().await.unwrap_err().code, ErrorCode::PermissionDenied);
    assert_eq!(denied.query_count(), 3);
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);
    assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
    for (field, value) in
        [("updateability", Val::Text("READ_ONLY".into())), ("database_guid", Val::Null), ("database_wide", Val::Int(0))]
    {
        let mut rows = replies(3, 16);
        rows[2] = Ok(vec![replace(&authority(3, 16), &[(field, value)])]);
        let (mut unavailable, trace) = source(rows, &request(), Some(1));
        assert!(unavailable.describe().await.is_err(), "{field}");
        assert_eq!(unavailable.query_count(), 3);
        assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        assert_eq!(unavailable.close().await, SourceShutdown::Quiescent);
    }
    for generation in [None, Some(0)] {
        let (mut unknown, _) = source(replies(3, 16), &request(), generation);
        assert_eq!(
            CollectionStop::from_error(&unknown.describe().await.unwrap_err()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(unknown.query_count(), 3);
        assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn original_database_instance_role_clock_and_connection_changes_cannot_complete_capture() {
    let mut rows = replies(5, 12);
    rows[2] = Ok(frame(5, 12)
        .iter()
        .map(|row| replace(row, &[("incarnation", Val::Text("foreign-logical-guid".into()))]))
        .collect());
    let (mut foreign_frame, trace) = source(rows, &request(), Some(1));
    assert_eq!(CollectionStop::from_error(&foreign_frame.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(foreign_frame.query_count(), 3);
    assert_eq!(foreign_frame.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    for (field, value) in [
        ("selected_database_id", Val::Int(8)),
        ("database_guid", Val::Text("replacement-database".into())),
        ("database_file_guid", Val::Text("replacement-file".into())),
        ("recovery_fork_guid", Val::Text("replacement-fork".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ] {
        let mut rows = replies(3, 16);
        rows[9] = Ok(vec![replace(&authority(3, 16), &[(field, value)])]);
        let (mut changed, _) = source(rows, &request(), Some(1));
        assert!(changed.describe().await.is_err(), "{field}");
        assert_eq!(changed.query_count(), 10);
        assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies(3, 16);
    rows[8] = Ok(vec![instance_epoch(101)]);
    let (mut changed, _) = source(rows, &request(), Some(1));
    assert!(changed.describe().await.is_err());
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    let mut rows = replies(3, 16);
    rows[9] =
        Ok(vec![replace(&authority(3, 16), &[("observed_at", Val::Text("2020-01-01T06:00:00.000000100Z".into()))])]);
    rows[12] =
        Ok(vec![replace(&authority(3, 16), &[("observed_at", Val::Text("2020-01-01T06:00:00.000000099Z".into()))])]);
    let (mut backwards, _) = source(rows, &request(), Some(1));
    backwards.describe().await.unwrap();
    drain_stream(backwards.as_mut(), TelemetryStream::OperationalSamples).await;
    assert_eq!(backwards.finish().await.unwrap(), SourceCompletion::Changed);
    assert_eq!(backwards.close().await, SourceShutdown::Quiescent);
    let (mut recycled, trace) = source(replies(3, 16), &request(), Some(1));
    trace.change_generation_at(13);
    recycled.describe().await.unwrap();
    drain_stream(recycled.as_mut(), TelemetryStream::OperationalSamples).await;
    assert!(recycled.finish().await.is_err());
    assert_eq!(recycled.query_count(), 13);
    assert_eq!(recycled.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_failed_and_stricter_caller_reads_keep_the_original_close_owner_without_fallback() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let (mut source, trace) = source(replies(3, 16), &request(), Some(1));
        trace.pause_on_query(4);
        if shutdown == SourceShutdown::Unconfirmed {
            trace.unconfirmed_shutdown();
        }
        assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.describe()).await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, shutdown);
        assert_eq!(trace.close_count(), 1);
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), 4);
    }
    let mut limited_request = request();
    limited_request.budget.max_queries = 4;
    let (mut limited, trace) = source(replies(3, 16), &limited_request, Some(1));
    assert_eq!(CollectionStop::from_error(&limited.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(limited.query_count(), 3);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let mut capped_request = request();
    capped_request.budget.max_snapshot_rows = 1;
    let (mut capped, _) = source(replies(3, 16), &capped_request, Some(1));
    let description = capped.describe().await.unwrap();
    let snapshot = description.observation.snapshot().unwrap();
    assert_eq!(snapshot.records, 1);
    assert_eq!(snapshot.sources[0].state, SourceState::Partial);
    assert_eq!(drain_stream(capped.as_mut(), TelemetryStream::OperationalSamples).await.len(), 1);
    assert_eq!(capped.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(capped.query_count(), MAX_BOXED_QUERIES);
    assert_eq!(capped.close().await, SourceShutdown::Quiescent);
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let mut rows = replies(3, 16);
        rows[3] = Err(ScriptError::Stopped(stop));
        let (mut failed, trace) = source(rows, &request(), Some(1));
        assert_eq!(CollectionStop::from_error(&failed.describe().await.unwrap_err()), stop);
        assert_eq!(failed.query_count(), 4);
        assert_eq!(failed.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn wrong_or_focused_selections_and_expanded_subjects_do_not_enter_the_task_factory() {
    let (_, focus) = activity_focus(activity_metadata_row(42), "task-wrong-focus", b"task-wrong-focus").await;
    let mut focused = request();
    focused.selection = CollectionSelection::focused_request_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
        Box::new(focus),
    );
    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&focused)).is_err());

    let mut shared = request();
    shared.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-namespace"),
            native: NativeIdentity::new("native-instance"),
        },
    };
    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(TelemetryRequest::Ordinary(&shared)).is_err());

    let selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Native(
        NativeDataset::Mssql(MssqlDataset::TaskSpace),
    )));
    assert!(selector.matches(&request()));
    assert!(!selector.matches(&CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::CurrentRequestMemory
        ))),
        budget: CollectionBudget::default(),
    }));
    assert!(!selector.matches(&focused));
    let question = question_request(true).await;
    assert_eq!(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors).selector(), selector);
    assert!(SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors).selector().matches(&question));
}

#[tokio::test]
async fn source_question_reuses_native_task_reader_on_a_known_readable_member_without_changing_default_policy() {
    for writable in [true, false] {
        let req = question_request(writable).await;
        let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
        let (mut source, trace) = source(with_native_role(replies(3, 16), Some(role)), &req, Some(1));
        let description = source.describe().await.unwrap();
        assert!(description.matches_request(&req).is_ok());
        assert_eq!(description.observation.execution_context().unwrap().database_writable, Some(writable));
        assert_eq!(drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await.len(), 2);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), MAX_BOXED_QUERIES);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.close_count(), 1);
        assert_eq!(trace_sql(&trace).iter().filter(|sql| sql.contains("FROM sys.dm_db_task_space_usage")).count(), 1);
    }
    let (mut ordinary, _) = source(with_native_role(replies(3, 16), Some("READ_ONLY")), &request(), Some(1));
    assert_eq!(ordinary.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(ordinary.query_count(), 3);
    assert_eq!(ordinary.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn source_question_rejects_a_before_after_role_sandwich_and_final_or_unknown_native_context() {
    for defect in ["frame-role", "frame-unknown", "final-role", "unknown-initial"] {
        let req = question_request(false).await;
        let mut rows = with_native_role(replies(3, 16), Some("READ_ONLY"));
        let index = match defect {
            "frame-role" | "frame-unknown" => 3,
            "final-role" => 12,
            _ => 2,
        };
        if let Ok(native) = &mut rows[index] {
            for row in native {
                *row = replace(
                    row,
                    &[(
                        "updateability",
                        if defect.contains("unknown") { Val::Null } else { Val::Text("READ_WRITE".into()) },
                    )],
                );
            }
        }
        let (mut source, trace) = source(rows, &req, Some(1));
        if defect == "final-role" {
            source.describe().await.unwrap();
            drain_stream(source.as_mut(), TelemetryStream::OperationalSamples).await;
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Changed);
        } else {
            assert!(source.describe().await.is_err());
            assert!(source.query_count() <= 4);
        }
        let before = source.query_count();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), before);
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn source_question_owner_mismatch_caller_limits_and_cancellation_cannot_restore_or_replace_native_authority() {
    let mut wrong = question_request(true).await;
    let CollectionSelection::SourceRead { execution, .. } = &mut wrong.selection else { panic!() };
    let SourceReadExecutionScope::Local(scope) = execution.as_mut() else { panic!() };
    let SourcePartition::InstanceLocal { epoch, .. } = &mut scope.partition else { panic!() };
    *epoch = Some("foreign-native-process".into());
    let (mut source, trace) = source(replies(3, 16), &wrong, Some(1));
    assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(trace_sql(&trace).iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
    let mut limited_request = question_request(true).await;
    limited_request.budget.max_queries = 4;
    let (mut limited, trace) = self::source(replies(3, 16), &limited_request, Some(1));
    assert_eq!(CollectionStop::from_error(&limited.describe().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(limited.query_count(), 3);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let req = question_request(true).await;
        let mut rows = replies(3, 16);
        rows[3] = Err(ScriptError::Stopped(stop));
        let (mut source, trace) = self::source(rows, &req, Some(1));
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        let calls = source.query_count();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), calls);
        assert_eq!(trace.close_count(), 1);
    }
}
