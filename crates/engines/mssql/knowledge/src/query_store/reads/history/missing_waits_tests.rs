//! An hour whose waits can't be read or added up keeps its runtime rows, and says at its end that the waits are missing.
use super::fixture::{authority, native_platform, options, pressure};
use super::{HistoryRead, HistorySelection};
use crate::query_store::fragment::QueryStoreFragment;
use crate::query_store::history::{HistoryPage, HistoryRow};
use crate::query_store::reads::{fixture::runtime_row, replicas};
use crate::row::{NativeRow, Val, replace};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_model::runtime_measurement::{MeasurementValue, RuntimeMetricKey};
use culprit_protocol::TelemetryStream::{self, QueryRuntime, QueryWaits};
use culprit_protocol::{
    CollectionBudget, CollectionStop, IntervalRecording, PartlyRecorded, wait_semantics::WaitCaptureState,
};

type Reply = ReadResult<Vec<NativeRow>>;

/// What the server says about the hour at the start of the read, and again at its end.
fn hour(options: NativeRow) -> [Reply; 4] {
    let at = |hour: &str| Val::Text(format!("2020-01-01T{hour}:00:00Z"));
    [
        Ok(vec![options]),
        Ok(vec![NativeRow::of(&[
            ("id", Val::Int(1)),
            ("starts", at("06")),
            ("ends", at("07")),
            ("has_older", Val::Int(1)),
            ("has_newer", Val::Int(1)),
        ])]),
        Ok(vec![replicas::fixture::row(7, 2, None)]),
        Ok(vec![NativeRow::of(&[("plan_id", Val::Int(4))])]),
    ]
}

/// A read of the hour with pages of this many rows, already past its description.
async fn described(options: NativeRow, page_rows: u32, answers: Vec<Reply>) -> HistoryRead<FakeRead> {
    let mut replies = vec![Ok(vec![native_platform(5)]), Ok(vec![authority(5)]), Ok(vec![pressure()])];
    replies.extend(hour(options));
    replies.extend(answers);
    let budget = CollectionBudget { page_rows, ..CollectionBudget::default() };
    let selection = HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", budget).unwrap();
    let mut read = HistoryRead::new(FakeRead::new(replies), selection, "fixture.invalid".into(), 1433);
    read.observe().await.unwrap();
    read
}

fn page(rows: Vec<NativeRow>) -> Vec<Reply> {
    vec![Ok(vec![pressure()]), Ok(rows)]
}

fn waited(plan: i64, total: i64) -> NativeRow {
    NativeRow::of(&[
        ("plan_id", Val::Int(plan)),
        ("replica_group_id", Val::Int(7)),
        ("execution_type", Val::Int(0)),
        ("wait_category", Val::Int(3)),
        ("wait_category_desc", Val::Text("Lock".into())),
        ("execution_type_desc", Val::Text("Regular".into())),
        ("total_query_wait_time_ms", Val::Int(total)),
        ("avg_query_wait_time_ms", Val::Float(1.0)),
        ("min_query_wait_time_ms", Val::Int(0)),
        ("max_query_wait_time_ms", Val::Int(total)),
        ("last_query_wait_time_ms", Val::Int(0)),
        ("stdev_query_wait_time_ms", Val::Float(0.0)),
    ])
}

fn ran(executions: i64) -> NativeRow {
    replace(&runtime_row(3_000), &[("count_executions", Val::Int(executions))])
}

fn assert_page(page: &HistoryPage, rows: usize) {
    let HistoryPage::Page { records, next_cursor: None } = page else { panic!("a last page") };
    assert_eq!(records.len(), rows);
}

/// The capture state that the end of the read gives.
async fn at_the_end(read: &mut HistoryRead<FakeRead>) -> WaitCaptureState {
    read.recheck().await.unwrap().metadata.settings.wait_capture
}

fn closing(options: NativeRow) -> Vec<Reply> {
    let mut replies = vec![Ok(vec![pressure()])];
    replies.extend(hour(options));
    replies.push(Ok(vec![authority(5)]));
    replies
}

#[tokio::test]
async fn waits_that_the_server_does_not_keep_stop_only_the_waits() {
    let without = replace(&options(5, true), &[("waits", Val::Int(0))]);
    let mut read = described(without, 10, page(vec![ran(1)])).await;
    let asked = read.session().calls.len();
    let stopped = read.read_page(QueryWaits, None).await.unwrap();
    assert!(matches!(stopped, HistoryPage::Stopped(CollectionStop::SourceUnavailable)));
    assert_eq!(read.session().calls.len(), asked, "nothing asks for waits that aren't there");
    assert_page(&read.read_page(QueryRuntime, None).await.unwrap(), 1);
}

#[tokio::test]
async fn waits_that_make_no_whole_count_leave_an_empty_page_and_are_missing_at_the_end() {
    let more_rows_than_a_page = (1, vec![waited(4, 5), waited(4, 5)]);
    let more_than_a_counter_holds = (10, vec![waited(4, i64::MAX); 3]);
    for (page_rows, rows) in [more_rows_than_a_page, more_than_a_counter_holds] {
        let mut answers = page(rows);
        answers.extend(closing(options(5, true)));
        let mut read = described(options(5, true), page_rows, answers).await;
        assert_page(&read.read_page(QueryWaits, None).await.unwrap(), 0);
        assert_eq!(at_the_end(&mut read).await, WaitCaptureState::Unavailable);
    }
}

#[tokio::test]
async fn runtime_rows_that_make_no_whole_count_end_the_read() {
    async fn error(stream: TelemetryStream, page_rows: u32, rows: Vec<NativeRow>) -> CollectionStop {
        let mut read = described(options(5, true), page_rows, page(rows)).await;
        CollectionStop::from_error(&read.read_page(stream, None).await.err().unwrap())
    }
    assert_eq!(error(QueryRuntime, 1, vec![ran(1), ran(2)]).await, CollectionStop::RowLimit);
    error(QueryRuntime, 10, vec![ran(i64::MAX); 3]).await;
    let unknown_plan = vec![waited(5, 5)];
    assert_eq!(error(QueryWaits, 10, unknown_plan).await, CollectionStop::SourceChanged);
}

#[tokio::test]
async fn a_number_that_can_not_be_right_is_missing_in_its_row_and_nothing_else_of_the_hour_is() {
    let wrong_time = [("avg_duration", Val::Float(-1.0)), ("plan_id", Val::Int(4)), ("execution_type", Val::Int(4))];
    let wrong_wait = [("total_query_wait_time_ms", Val::Int(-1)), ("wait_category", Val::Int(4))];
    let mut answers = page(vec![ran(1), replace(&ran(2), &wrong_time)]);
    answers.extend(page(vec![waited(4, 5), replace(&waited(4, 5), &wrong_wait)]));
    let mut read = described(options(5, true), 10, answers).await;
    let HistoryPage::Page { records, .. } = read.read_page(QueryRuntime, None).await.unwrap() else { panic!() };
    let average = |row: &HistoryRow, key: RuntimeMetricKey| {
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryRuntime(row), .. } = row else { panic!() };
        (row.executions.get(), row.metric(&key).unwrap().average)
    };
    let [whole, lacking] = records.as_slice() else { panic!("{} rows", records.len()) };
    assert_eq!(average(whole, RuntimeMetricKey::Duration), (1, Some(3_000.0)));
    assert_eq!(average(lacking, RuntimeMetricKey::Duration), (2, None));
    assert_eq!(average(lacking, RuntimeMetricKey::CpuTime), (2, Some(1_500.0)));
    let HistoryPage::Page { records, .. } = read.read_page(QueryWaits, None).await.unwrap() else { panic!() };
    let totals = records.iter().map(|row| {
        let HistoryRow::Fragment { measurement: QueryStoreFragment::QueryWaits(row), .. } = row else { panic!() };
        (row.total.clone(), row.average)
    });
    assert!(totals.eq([(Some(MeasurementValue::count(5)), Some(1.0)), (None, Some(1.0))]));
}

/// Without them, nobody knows what the other numbers of the row are about.
#[tokio::test]
async fn a_row_without_its_plan_its_outcome_or_its_runs_ends_the_read() {
    for column in ["plan_id", "execution_type", "count_executions"] {
        let row = replace(&ran(1), &[(column, Val::Int(-1))]);
        let mut read = described(options(5, true), 10, page(vec![ran(1), row])).await;
        let error = read.read_page(QueryRuntime, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{column}");
    }
}

#[tokio::test]
async fn the_end_of_a_read_calls_only_missing_waits_missing_and_still_shows_a_changed_setting() {
    let off = replace(&options(5, true), &[("wait_stats_capture_mode_desc", Val::Text("OFF".into()))]);
    let whole = vec![waited(4, 5)];
    let too_many = vec![waited(4, 5), waited(4, 5)];
    for (rows, at_end, expected) in [
        (whole.clone(), options(5, true), WaitCaptureState::Enabled),
        (whole, off.clone(), WaitCaptureState::Disabled),
        (too_many, off, WaitCaptureState::Disabled),
    ] {
        let mut answers = page(rows);
        answers.extend(closing(at_end));
        let mut read = described(options(5, true), 1, answers).await;
        read.read_page(QueryWaits, None).await.unwrap();
        assert_eq!(at_the_end(&mut read).await, expected);
    }
}

/// It became full while the hour ran. Its borders are the usual ones, and nothing in its rows says so.
#[tokio::test]
async fn an_hour_in_which_query_store_became_full_isnt_whole() {
    let full = [("actual_state_desc", Val::Text("READ_ONLY".into())), ("readonly_reason", Val::Int(65_536))];
    let read = |options: NativeRow, newer: i64| async move {
        let mut replies = vec![Ok(vec![native_platform(5)]), Ok(vec![authority(5)]), Ok(vec![pressure()])];
        let [options, interval, rest @ ..] = hour(options);
        let interval = replace(&interval.unwrap()[0], &[("has_newer", Val::Int(newer))]);
        replies.extend([options, Ok(vec![interval])]);
        replies.extend(rest);
        let selection =
            HistorySelection::new("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z", CollectionBudget::default()).unwrap();
        let mut read = HistoryRead::new(FakeRead::new(replies), selection, "fixture.invalid".into(), 1433);
        read.observe().await.unwrap().recording
    };
    let stopped = IntervalRecording::MaybePartly { because: PartlyRecorded::Stopped };
    assert_eq!(read(replace(&options(5, true), &full), 0).await, stopped);
    assert_eq!(read(replace(&options(5, true), &full), 1).await, IntervalRecording::Throughout, "a later hour");
    assert_eq!(read(options(5, true), 0).await, IntervalRecording::Throughout);
}
