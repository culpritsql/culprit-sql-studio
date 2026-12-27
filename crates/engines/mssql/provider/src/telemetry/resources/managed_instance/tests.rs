use super::*;
use crate::read::{NativeStreamRead, Parameter, ReadResult};
use crate::resources::managed_instance::tests::{StreamRead, empty_frame, first, frame, metadata};
use crate::resources::test_support::replace;
use crate::value::{Rec, Val};
use chrono::{DateTime, Utc};
use culprit_model::SourceState;
use culprit_mssql_knowledge::resources::reads::history::managed_instance::fixture::layout_rows;
use culprit_mssql_knowledge::session::SqlServerSession;
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Default)]
struct Calls {
    queries: AtomicU32,
    closed: AtomicU32,
}
struct ObservedRead {
    native: StreamRead,
    calls: Arc<Calls>,
    changed_at: Option<u32>,
    unknown: bool,
}
impl ObservedRead {
    fn new(replies: Vec<ReadResult<Vec<Rec>>>) -> Self {
        Self {
            native: StreamRead::new(replies).with_query_limit(11),
            calls: Arc::new(Calls::default()),
            changed_at: None,
            unknown: false,
        }
    }
}
#[async_trait]
impl SqlServerSession for ObservedRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.calls.queries.fetch_add(1, Ordering::SeqCst);
        self.native.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.native.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        if self.unknown {
            None
        } else {
            Some(if self.changed_at.is_some_and(|at| self.queries() >= at) { 2 } else { 1 })
        }
    }
    async fn close(&mut self) -> SourceShutdown {
        self.calls.closed.fetch_add(1, Ordering::SeqCst);
        self.native.close().await
    }
}

impl NativeRead for ObservedRead {}
#[async_trait]
impl NativeStreamRead for ObservedRead {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.calls.queries.fetch_add(1, Ordering::SeqCst);
        self.native.begin_stream(sql, parameters, limit).await
    }
    async fn next_batch(&mut self) -> ReadResult<crate::read::ReadBatch> {
        self.native.next_batch().await
    }
}

fn subject() -> CollectionSubject {
    let owner = instance::observation(&metadata("2020-01-01T06:09:59Z")).unwrap().identity().unwrap().clone();
    CollectionSubject::Shared { resource: owner }
}

fn bounds(from: &str, until: &str) -> (DateTime<Utc>, DateTime<Utc>) {
    (
        DateTime::parse_from_rfc3339(from).unwrap().with_timezone(&Utc),
        DateTime::parse_from_rfc3339(until).unwrap().with_timezone(&Utc),
    )
}

fn default_bounds() -> (DateTime<Utc>, DateTime<Utc>) {
    bounds("2020-01-01T06:00:00Z", "2020-01-01T06:01:00Z")
}

fn replies(rows: Vec<Rec>) -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![metadata("2020-01-01T06:09:59Z")]),
        Ok(layout_rows()),
        Ok(vec![crate::instance::test_support::epoch(100)]),
        Ok(rows),
        Ok(vec![metadata("2020-01-01T06:10:01Z")]),
        Ok(vec![crate::instance::test_support::epoch(100)]),
    ]
}

fn native_reader(
    io: ObservedRead,
    window: (DateTime<Utc>, DateTime<Utc>),
    budget: &CollectionBudget,
) -> Result<Reader<ObservedRead>> {
    let selection = ManagedInstanceSelection::new(&subject(), window, budget)?;
    Ok(Reader { io, capture: Capture::new(selection), steps: Steps::default() })
}

/// What a history over every column sends.
pub(in crate::telemetry::resources) async fn calls(
    budget: &CollectionBudget,
) -> Vec<crate::resources::test_support::Call> {
    let mut source = native_reader(ObservedRead::new(replies(vec![first()])), default_bounds(), budget).unwrap();
    source.observe().await.unwrap();
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    source.io.native.buffered.calls
}

#[tokio::test]
async fn frozen_frame_keeps_the_original_history_and_one_reader_until_exact_final_verification() {
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let reader = ObservedRead::new(replies(vec![first(), frame("2020-01-01T06:00:15Z", "2020-01-01T06:00:30Z")]));
    let calls = reader.calls.clone();
    let mut source = native_reader(reader, default_bounds(), &budget).unwrap();
    assert_eq!(source.query_count(), 0);
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.history.coverage.records, 2);
    assert_eq!(captured.history.observed_at, "2020-01-01T06:10:00.000000000Z");
    assert_eq!(captured.samples.len(), 2);
    assert_eq!(source.query_count(), 4);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(calls.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn native_lookahead_yields_a_retained_partial_prefix_without_extra_population_reads() {
    let budget = CollectionBudget { max_snapshot_rows: 1, ..CollectionBudget::default() };
    let reader = ObservedRead::new(replies(vec![first(), frame("2020-01-01T06:00:15Z", "2020-01-01T06:00:30Z")]));
    let mut source = native_reader(reader, default_bounds(), &budget).unwrap();
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.history.coverage.state, SourceState::Partial);
    assert!(!captured.history.coverage.complete_scope);
    assert_eq!(captured.history.coverage.stopped, Some(CollectionStop::RowLimit));
    assert_eq!(captured.history.native_rows, 2);
    assert_eq!(captured.samples.len(), 1);
    assert_eq!(source.query_count(), 4);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    let _ = source.close().await;
}

#[tokio::test]
async fn delayed_empty_and_native_permission_or_layout_gaps_are_not_a_healthy_zero() {
    let mut source =
        native_reader(ObservedRead::new(replies(vec![empty_frame()])), default_bounds(), &CollectionBudget::default())
            .unwrap();
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.history.coverage.state, SourceState::Partial);
    assert_eq!(captured.history.coverage.records, 0);
    assert!(!captured.history.coverage.complete_scope);
    assert!(captured.samples.is_empty());
    assert!(source.verify().await.unwrap());
    let _ = source.close().await;
    for denied in [false, true] {
        let layout = if denied {
            layout_rows().iter().map(|row| replace(row, &[("server_state", Val::Int(0))])).collect()
        } else {
            layout_rows()
                .into_iter()
                .filter(|row| crate::read::text(row, "native_column").unwrap() != "start_time")
                .collect()
        };
        let responses =
            vec![Ok(vec![metadata("2020-01-01T06:09:59Z")]), Ok(layout), Ok(vec![metadata("2020-01-01T06:10:01Z")])];
        let mut source =
            native_reader(ObservedRead::new(responses), default_bounds(), &CollectionBudget::default()).unwrap();
        let captured = source.observe().await.unwrap();
        assert_eq!(captured.history.coverage.state, SourceState::Unavailable);
        assert_eq!(
            captured.history.coverage.error_code,
            Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
        );
        assert!(captured.history.current_reader.is_none());
        assert!(captured.samples.is_empty());
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 3, "no denied/unsupported history or epoch query");
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn boxed_instances_do_not_dispatch_managed_instance_layout_or_history_sql() {
    let before = replace(&metadata("2020-01-01T06:09:59Z"), &[("edition", Val::Int(3))]);
    let after = replace(&metadata("2020-01-01T06:10:01Z"), &[("edition", Val::Int(3))]);
    let mut source = native_reader(
        ObservedRead::new(vec![Ok(vec![before]), Ok(vec![after])]),
        default_bounds(),
        &CollectionBudget::default(),
    )
    .unwrap();
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.history.coverage.error_code, Some(ErrorCode::Unsupported));
    assert_eq!(captured.history.native_engine_edition, 3);
    assert!(captured.samples.is_empty());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 2);
    let _ = source.close().await;
}

#[tokio::test]
async fn final_member_process_epoch_clock_and_connection_changes_withdraw_the_original_capture() {
    for label in ["member", "process", "epoch", "clock", "connection"] {
        let mut responses = replies(vec![first()]);
        match label {
            "member" => {
                responses[4] =
                    Ok(vec![replace(&metadata("2020-01-01T06:10:01Z"), &[("server_name", Val::Text("other".into()))])])
            }
            "process" => {
                responses[4] = Ok(vec![replace(&metadata("2020-01-01T06:10:01Z"), &[("process_id", Val::Int(43))])])
            }
            "epoch" => responses[5] = Ok(vec![crate::instance::test_support::epoch(101)]),
            "clock" => responses[4] = Ok(vec![metadata("2020-01-01T06:09:59Z")]),
            _ => {}
        }
        let mut reader = ObservedRead::new(responses);
        if label == "connection" {
            reader.changed_at = Some(5)
        }
        let mut source = native_reader(reader, default_bounds(), &CollectionBudget::default()).unwrap();
        source.observe().await.unwrap();
        assert!(!source.verify().await.unwrap(), "{label}");
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn unknown_or_changed_original_connection_and_cancelled_description_stop_at_the_failing_step() {
    for label in ["unknown", "changed-layout", "changed-epoch", "changed"] {
        let mut reader = ObservedRead::new(replies(vec![first()]));
        reader.unknown = label == "unknown";
        reader.changed_at = match label {
            "changed-layout" => Some(2),
            "changed-epoch" => Some(3),
            "changed" => Some(4),
            _ => None,
        };
        let mut source = native_reader(reader, default_bounds(), &CollectionBudget::default()).unwrap();
        assert!(source.observe().await.is_err(), "{label}");
        let queries = source.query_count();
        assert_eq!(
            queries,
            match label {
                "unknown" => 1,
                "changed-layout" => 2,
                "changed-epoch" => 3,
                _ => 4,
            },
            "{label}"
        );
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), queries);
        let _ = source.close().await;
    }
    let mut reader = ObservedRead::new(vec![]);
    reader.native = StreamRead::new(vec![]).pause_on_query(1);
    reader.native.buffered.shutdown = SourceShutdown::Unconfirmed;
    let calls = reader.calls.clone();
    let mut source = native_reader(reader, default_bounds(), &CollectionBudget::default()).unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(calls.closed.load(Ordering::SeqCst), 1);
}

#[test]
fn bounded_window_and_native_frame_reserve_lookahead_and_keep_the_total_including_setup() {
    let budget = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!(budget.max_queries, 12);
    assert_eq!(crate::read::ReadSession::budget_after_setup(budget.clone()).unwrap().max_queries, 11);
    assert_eq!(budget.statement_timeout_ms, 1_000);
    assert_eq!(budget.total_timeout_ms, 5_000);
    assert_eq!(row_limit(&budget), 512);
    let mut tiny = budget.clone();
    tiny.page_bytes = 1024;
    assert_eq!(row_limit(&tiny), 512, "native total_bytes and delivery page_bytes have separate owners");
    tiny.max_pages = 1;
    assert_eq!(row_limit(&tiny), 64, "retain the caller's explicit total delivery-row ceiling");
    assert!(
        native_reader(
            ObservedRead::new(vec![]),
            bounds("2020-01-01T06:00:00Z", "2020-01-01T09:00:00Z"),
            &CollectionBudget::default(),
        )
        .is_err()
    );
}

#[tokio::test]
async fn two_hour_native_history_reads_all_samples_with_one_paid_native_query() {
    let start = chrono::DateTime::parse_from_rfc3339("2020-01-01T06:00:00Z").unwrap();
    let rows = (0..480)
        .map(|index| {
            let end = start + chrono::Duration::seconds(index * 15);
            replace(
                &frame(&(end - chrono::Duration::seconds(15)).to_rfc3339(), &end.to_rfc3339()),
                &[("observed_at", Val::Text("2020-01-01T08:10:00Z".into()))],
            )
        })
        .collect();
    let mut responses = replies(rows);
    responses[0] = Ok(vec![metadata("2020-01-01T08:09:59Z")]);
    responses[4] = Ok(vec![metadata("2020-01-01T08:10:01Z")]);
    let mut source = native_reader(
        ObservedRead::new(responses),
        bounds("2020-01-01T06:00:00Z", "2020-01-01T08:00:00Z"),
        &CollectionBudget::default(),
    )
    .unwrap();
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.history.coverage.records, 480);
    assert_eq!(captured.history.native_rows, 480);
    assert_eq!(captured.samples.len(), 480);
    assert_eq!(source.query_count(), 4, "all native batches belong to one selected query, not repeated reads");
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancellation_with_a_started_stream_retires_the_same_owner_before_any_final_query() {
    let mut reader = ObservedRead::new(replies(vec![first()]));
    reader.native.pause_batches = true;
    reader.native.buffered.shutdown = SourceShutdown::Unconfirmed;
    let calls = reader.calls.clone();
    let mut source = native_reader(reader, default_bounds(), &CollectionBudget::default()).unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 4);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(calls.closed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_history_retry_cannot_verify_the_previous_observation() {
    let mut responses = replies(vec![first()]);
    responses.push(Err(ReadError::Stopped(CollectionStop::TimedOut)));
    let io = ObservedRead::new(responses);
    let mut source = native_reader(io, default_bounds(), &CollectionBudget::default()).unwrap();
    source.observe().await.unwrap();
    assert!(source.verify().await.unwrap());
    assert!(source.observe().await.is_err());
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_history_that_stops_says_whether_it_had_begun_to_read_its_rows() {
    for (failing, step, page) in [
        (0, ReadStep::Describe, None),
        (2, ReadStep::Describe, None),
        (3, ReadStep::Page, Some(1)),
        (4, ReadStep::Recheck, None),
    ] {
        let mut replies = replies(vec![first()]);
        replies[failing] = Err(ReadError::Stopped(CollectionStop::TimedOut));
        let mut source =
            native_reader(ObservedRead::new(replies), default_bounds(), &CollectionBudget::default()).unwrap();
        assert_eq!(source.observe().await.is_ok(), failing > 3);
        assert!(failing <= 3 || source.verify().await.is_err());
        let _ = source.close().await;
        let read = source.stopped_read().unwrap();
        assert_eq!((read.step, read.page), (Some(step), page), "{failing}");
    }
}
