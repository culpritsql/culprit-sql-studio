//! What the log capture of a database reports, from both of its families.
use crate::read::FrozenReader;
use crate::resources::test_support::refusal;
use crate::{
    read::{NativeRead, Parameter, ReadError, ReadResult, ReadSession},
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_model::{ErrorCode, ResetMarker, SourceState};
use culprit_mssql_knowledge::operations::cdc::{MAX_MSSQL_CDC_ERROR_ROWS, MssqlCdcData, MssqlCdcPermission};
use culprit_mssql_knowledge::operations::change_capture::{ChangeCaptureRecord, MssqlChangeCaptureFamily};
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_mssql_knowledge::{operations::reads::change_capture::Capture, session::FrozenRequest};
use culprit_protocol::CollectionSubject;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;
use std::sync::{
    Mutex,
    atomic::{AtomicU32, Ordering},
};

#[derive(Default)]
struct Trace {
    closed: AtomicU32,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}
struct Reader {
    native: FakeRead,
    trace: Arc<Trace>,
    generation: Option<u64>,
}
#[async_trait::async_trait]
impl SqlServerSession for Reader {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.trace.calls.lock().unwrap().push((
            sql.into(),
            parameters
                .iter()
                .map(|parameter| match parameter {
                    Parameter::Text(value) => value.clone(),
                    Parameter::Integer(value) => value.to_string(),
                    Parameter::Binary8(value) => crate::value::hex(value),
                    Parameter::NullInteger | Parameter::NullText => "NULL".into(),
                })
                .collect(),
        ));
        self.native.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.native.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closed.fetch_add(1, Ordering::SeqCst);
        self.native.close().await
    }
}

impl NativeRead for Reader {}

fn bounded_budget(budget: &CollectionBudget) -> CollectionBudget {
    crate::capture_budgets::bounded("mssql.cdc", budget)
}

fn declaration(family: MssqlChangeCaptureFamily, budget: CollectionBudget) -> Capture {
    family.capture(opening(CollectionSubject::Database, budget)).unwrap()
}

fn authority(at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(3),
        &[
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("observed_at", Val::Text(at.into())),
        ],
    )
}
fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![crate::instance::test_support::metadata()]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::cdc::fixture::status_row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::cdc::fixture::scan_row()]),
        Ok(vec![culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row()]),
        Ok(vec![culprit_mssql_knowledge::operations::reads::cdc::fixture::error_row()]),
        Ok(vec![Rec::of(&[
            ("observed_at", Val::Text("2020-01-01T06:00:01Z".into())),
            ("metadata_visibility", Val::Int(1)),
        ])]),
        Ok(vec![crate::instance::test_support::metadata()]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ]
}

fn reader_with_replies(
    rows: Vec<ReadResult<Vec<Rec>>>,
    family: MssqlChangeCaptureFamily,
    budget: &CollectionBudget,
    generation: Option<u64>,
) -> (FrozenReader<Reader, Capture>, Arc<Trace>) {
    let bounded = bounded_budget(budget);
    let trace = Arc::new(Trace::default());
    let native = FakeRead::new(rows).with_query_limit(bounded.max_queries);
    let io = Reader { native, trace: trace.clone(), generation };
    (FrozenReader::bind(io, declaration(family, bounded)), trace)
}

#[tokio::test]
async fn original_owner_keeps_exact_twelve_dispatches_unknown_reset_and_three_independent_sources() {
    let (mut reader, trace) =
        reader_with_replies(replies(), MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.records.len(), 3);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 12);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    assert_eq!(frame.context.target.database().unwrap().incarnation, None);
    for row in &frame.records {
        let ChangeCaptureRecord::Cdc(point) = row else { unreachable!() };
        assert_eq!(point.reset, ResetMarker::Unknown);
    }
    let calls = trace.calls.lock().unwrap();
    let status = calls.iter().find(|(sql, _)| sql.contains("AS scan_layout")).unwrap();
    assert_eq!(status.1, ["VIEW DATABASE PERFORMANCE STATE"]);
    assert!(calls.iter().all(|(sql, _)| !sql.contains("error_message")));
}

#[tokio::test]
async fn disabled_null_permission_and_readonly_do_not_query_or_invent_empty_native_populations() {
    for change in ["disabled", "null", "denied", "readonly"] {
        let mut rows = replies();
        let (key, value) = match change {
            "disabled" => ("enabled", Val::Int(0)),
            "null" => ("enabled", Val::Null),
            _ => ("has_permission", Val::Int(0)),
        };
        if change == "readonly" {
            for index in [2, 11] {
                let original = rows[index].as_ref().unwrap()[0].clone();
                rows[index] = Ok(vec![replace(&original, &[("updateability", Val::Text("READ_ONLY".into()))])]);
            }
        } else {
            rows[3] = Ok(vec![replace(
                &culprit_mssql_knowledge::operations::reads::cdc::fixture::status_row(),
                &[(key, value)],
            )]);
        }
        rows.drain(4..8);
        let (mut reader, _) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
        let frame = reader.observe().await.unwrap();
        assert_eq!(frame.records.len(), 1);
        assert!(reader.verify().await.unwrap());
        assert_eq!(reader.query_count(), 8);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let expected = if change == "disabled" { SourceState::NotApplicable } else { SourceState::Unavailable };
        assert!(frame.sources.iter().skip(1).all(|source| source.state == expected), "{change}");
    }
}

#[tokio::test]
async fn one_denied_dmv_preserves_original_other_facts_but_fences_prevent_followup_sql() {
    let mut rows = replies();
    rows[5] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.records.len(), 2);
    assert!(reader.verify().await.unwrap());
    assert_eq!(frame.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::QueryLimit,
        CollectionStop::SourceChanged,
    ] {
        let mut rows = replies();
        rows[5] = Err(ReadError::Stopped(stop));
        let (mut reader, trace) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
        assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), stop);
        assert_eq!(reader.query_count(), 6);
        let _ = reader.close().await;
        assert_eq!(trace.calls.lock().unwrap().len(), 6);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn error_lookahead_keeps_duplicate_original_positions_and_explicit_partial_coverage() {
    let mut rows = replies();
    rows[7] =
        Ok(vec![culprit_mssql_knowledge::operations::reads::cdc::fixture::error_row(); MAX_MSSQL_CDC_ERROR_ROWS + 1]);
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    let coverage = &frame.sources[2];
    assert_eq!(coverage.records, 64);
    assert_eq!(coverage.state, SourceState::Partial);
    assert!(!coverage.complete_scope);
    assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    let errors = frame
        .records
        .iter()
        .filter_map(|row| match row {
            ChangeCaptureRecord::Cdc(point) if matches!(point.data, MssqlCdcData::Error(_)) => Some(point.position),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(errors, (1..=64).collect::<Vec<_>>());
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn missing_layout_keeps_the_other_native_dmv_and_never_executes_a_fallback() {
    let mut rows = replies();
    rows[3] = Ok(vec![replace(
        &culprit_mssql_knowledge::operations::reads::cdc::fixture::status_row(),
        &[("scan_layout", Val::Int(0))],
    )]);
    rows.drain(4..6);
    let (mut reader, trace) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert_eq!(frame.records.len(), 2);
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 10);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(!trace.calls.lock().unwrap().iter().any(|(sql, _)| sql.contains("FROM sys.dm_cdc_log_scan_sessions")));
}

#[tokio::test]
async fn final_role_member_database_or_clock_changes_withhold_completion() {
    for change in ["role", "member", "database", "clock"] {
        let mut rows = replies();
        let index = if change == "member" { 9 } else { 11 };
        let original = rows[index].as_ref().unwrap()[0].clone();
        let (key, value) = match change {
            "role" => ("updateability", Val::Text("READ_ONLY".into())),
            "member" => ("process_id", Val::Int(43)),
            "database" => ("database_guid", Val::Text("other".into())),
            _ => ("observed_at", Val::Text("2019-01-01T06:00:00Z".into())),
        };
        rows[index] = Ok(vec![replace(&original, &[(key, value)])]);
        let (mut reader, _) =
            reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
        reader.observe().await.unwrap();
        assert!(!matches!(reader.verify().await, Ok(true)), "{change}");
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unknown_original_connection_and_foreign_native_dbid_refuse_without_followup() {
    for generation in [None, Some(0)] {
        let (mut reader, _) =
            reader_with_replies(replies(), MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), generation);
        assert!(reader.observe().await.is_err());
        assert_eq!(reader.query_count(), 3);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies();
    rows[5] = Ok(vec![replace(
        &culprit_mssql_knowledge::operations::reads::cdc::fixture::scan_row(),
        &[("database_id", Val::Int(1))],
    )]);
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(reader.query_count(), 6);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn stricter_caller_query_limit_does_not_turn_into_complete_empty_results() {
    let limit = CollectionBudget { max_queries: 5, ..Default::default() };
    let (mut reader, _) = reader_with_replies(replies(), MssqlChangeCaptureFamily::Cdc, &limit, Some(1));
    assert_eq!(CollectionStop::from_error(&reader.observe().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(reader.query_count(), 5);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_2019_status_requires_database_state_without_the_2022_permission_substitution() {
    let mut rows = replies();
    for index in [0, 9] {
        let original = rows[index].as_ref().unwrap()[0].clone();
        rows[index] = Ok(vec![replace(&original, &[("major", Val::Text("15".into()))])]);
    }
    for index in [2, 11] {
        let original = rows[index].as_ref().unwrap()[0].clone();
        rows[index] = Ok(vec![replace(&original, &[("major", Val::Int(15))])]);
    }
    let (mut reader, trace) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    let frame = reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let calls = trace.calls.lock().unwrap();
    let status = calls.iter().find(|(sql, _)| sql.contains("AS scan_layout")).unwrap();
    assert_eq!(status.1, ["VIEW DATABASE STATE"]);
    assert!(frame.records.iter().any(|row| matches!(
        row,
        ChangeCaptureRecord::Cdc(point)
            if matches!(&point.data, MssqlCdcData::Status(status) if status.native_major == 15 && status.permission == MssqlCdcPermission::ViewDatabaseState)
    )));
}

#[tokio::test]
async fn one_row_budget_preserves_original_status_and_records_each_unread_population_without_dispatch() {
    let mut rows = replies();
    rows.drain(4..8);
    let budget = CollectionBudget { max_snapshot_rows: 1, ..Default::default() };
    let (mut reader, trace) = reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &budget, Some(1));
    let frame = reader.observe().await.unwrap();
    assert_eq!(reader.query_count(), 5);
    assert_eq!(frame.records.len(), 1);
    assert!(matches!(
        &frame.records[0],
        ChangeCaptureRecord::Cdc(point) if matches!(&point.data, MssqlCdcData::Status(status) if status.enabled == Some(true))
    ));
    assert_eq!(frame.sources[0].state, SourceState::Collected);
    for coverage in frame.sources.iter().skip(1) {
        assert_eq!(coverage.state, SourceState::Unavailable);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.stopped, Some(CollectionStop::RowLimit));
    }
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.query_count(), 8);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let calls = trace.calls.lock().unwrap();
    assert!(
        !calls
            .iter()
            .any(|(sql, _)| sql.contains("FROM sys.dm_cdc_log_scan_sessions") || sql.contains("FROM sys.dm_cdc_errors"))
    );
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
}

pub(super) mod change_feed;

#[tokio::test]
async fn failed_second_observation_retires_the_first_observation_authority() {
    let mut rows = replies();
    rows.insert(9, Err(ReadError::Stopped(CollectionStop::SourceUnavailable)));
    let (mut reader, _) =
        reader_with_replies(rows, MssqlChangeCaptureFamily::Cdc, &CollectionBudget::default(), Some(1));
    reader.observe().await.unwrap();
    assert!(reader.observe().await.is_err());
    let queries = reader.query_count();
    let error = reader.verify().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert_eq!(reader.query_count(), queries);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
