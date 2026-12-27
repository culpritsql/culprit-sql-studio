//! For some minutes after an interval has closed, Query Store returns some of its counts in several rows. The numbers
//! of rows and the totals are those of two intervals that no collector could export at the first try.
use super::*;
use crate::read::ReadResult;
use culprit_mssql_knowledge::row::integer;
use std::collections::BTreeMap;

const GROUP: i64 = 1;

/// The rows of `counts` plans. The first plans have two rows each, until there are `rows` rows.
fn in_parts(rows: usize, counts: usize, total: u64, row: fn(i64, i64) -> Rec) -> Vec<Rec> {
    let twice = rows - counts;
    let amount = |index: usize| total / rows as u64 + u64::from((index as u64) < total % rows as u64);
    (0..rows)
        .map(|index| {
            let plan = if index < 2 * twice { index / 2 } else { index - twice };
            of_plan(plan as i64 + 1, &row(GROUP, amount(index) as i64))
        })
        .collect()
}

fn of_plan(plan: i64, row: &Rec) -> Rec {
    replace(row, &[("plan_id", Val::Int(plan)), ("definition_plan_id", Val::Int(plan))])
}

fn executions(group: i64, executions: i64) -> Rec {
    replace(&identified_runtime(group, 1_000), &[("count_executions", Val::Int(executions))])
}

/// What Query Store returns some minutes later: one row for each plan.
fn combined(parts: &[Rec], amount: &str, row: fn(i64, i64) -> Rec) -> Vec<Rec> {
    let mut plans = BTreeMap::<i64, i64>::new();
    for part in parts {
        *plans.entry(integer(part, "plan_id").unwrap()).or_default() += integer(part, amount).unwrap();
    }
    plans.into_iter().map(|(plan, amount)| of_plan(plan, &row(GROUP, amount))).collect()
}

/// The replies of a server that sends one row more than a page holds, and starts the next page with that row's plan.
fn pages(rows: &[Rec], page_rows: usize) -> Vec<ReadResult<Vec<Rec>>> {
    let mut replies = vec![];
    let mut start = 0;
    loop {
        let page = &rows[start..rows.len().min(start + page_rows + 1)];
        replies.extend([Ok(vec![pressure()]), Ok(page.to_vec())]);
        if page.len() <= page_rows {
            return replies;
        }
        let unfinished = integer(&page[page_rows], "plan_id").unwrap();
        start = rows.iter().position(|row| integer(row, "plan_id").unwrap() == unfinished).unwrap();
    }
}

fn reader(replies: Vec<ReadResult<Vec<Rec>>>, page_rows: usize) -> HistoryReader<FakeRead> {
    let mut description = description_rows();
    description[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(1_000))])]);
    description.extend(replies);
    let budget = CollectionBudget { page_rows: page_rows as u32, ..Default::default() };
    history_reader(FakeRead::new(description), budget, "fixture.invalid".into(), 1433).unwrap()
}

/// All counts of a stream, each once, with its executions or its milliseconds.
async fn drain(reader: &mut HistoryReader<FakeRead>, stream: TelemetryStream) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    let mut cursor = None;
    loop {
        let HistoryPage::Page { records, next_cursor } = reader.read_page(stream, cursor.as_deref()).await.unwrap()
        else {
            panic!("a page of counts")
        };
        for record in records {
            let HistoryRow::Fragment { measurement, .. } = record else { panic!("a count") };
            let (key, category, amount) = match measurement {
                QueryStoreFragment::QueryRuntime(row) => (row.key, String::new(), row.executions.get()),
                QueryStoreFragment::QueryWaits(row) => {
                    (row.key, row.category, row.total.as_ref().and_then(|total| total.integer()).unwrap())
                }
            };
            let identity = format!("{} {category}", serde_json::to_string(&key.native).unwrap());
            assert!(counts.insert(identity, amount).is_none(), "one row for each count");
        }
        cursor = next_cursor;
        if cursor.is_none() {
            return counts;
        }
    }
}

#[tokio::test]
async fn the_first_read_after_the_close_has_the_same_counts_and_totals_as_a_read_after_query_store_combined_them() {
    for (runtime, waits) in [((660, 532, 125_497), (282, 244, 26_175)), ((424, 291, 219_663), (354, 241, 262_306))] {
        let first = [
            in_parts(runtime.0, runtime.1, runtime.2, executions),
            in_parts(waits.0, waits.1, waits.2, identified_wait),
        ];
        let later = [
            combined(&first[0], "count_executions", executions),
            combined(&first[1], "total_query_wait_time_ms", identified_wait),
        ];
        // With 99 rows a page ends between the two rows of a plan.
        for page_rows in [99, 500] {
            let mut reads = vec![];
            for [runtime, waits] in [&first, &later] {
                let mut replies = pages(runtime, page_rows);
                replies.extend(pages(waits, page_rows));
                let mut reader = reader(replies, page_rows);
                reader.observe().await.unwrap();
                reads.push([
                    drain(&mut reader, TelemetryStream::QueryRuntime).await,
                    drain(&mut reader, TelemetryStream::QueryWaits).await,
                ]);
            }
            assert_eq!(reads[0], reads[1], "the later read replaces every count of the first one");
            for (counts, (_, expected, total)) in reads[0].iter().zip([runtime, waits]) {
                assert_eq!((counts.len(), counts.values().sum::<u64>()), (expected, total));
            }
        }
    }
}

#[tokio::test]
async fn plans_outcomes_and_wait_categories_of_one_query_stay_apart() {
    let mut runtime = vec![];
    let mut waits = vec![];
    for plan in [4, 5] {
        for outcome in [0, 3, 4] {
            let outcome = [("execution_type", Val::Int(outcome))];
            runtime.extend([1, 10].map(|count| replace(&of_plan(plan, &executions(GROUP, count)), &outcome)));
            for category in [3, 4] {
                let category = [("wait_category", Val::Int(category))];
                waits.extend(
                    [7, 70].map(|wait| {
                        replace(&replace(&of_plan(plan, &identified_wait(GROUP, wait)), &outcome), &category)
                    }),
                );
            }
        }
    }
    let mut replies = pages(&runtime, 500);
    replies.extend(pages(&waits, 500));
    let mut reader = reader(replies, 500);
    reader.observe().await.unwrap();
    let runtime = drain(&mut reader, TelemetryStream::QueryRuntime).await;
    assert_eq!((runtime.len(), runtime.values().all(|count| *count == 11)), (6, true));
    let waits = drain(&mut reader, TelemetryStream::QueryWaits).await;
    assert_eq!((waits.len(), waits.values().all(|wait| *wait == 77)), (12, true));
}

#[tokio::test]
async fn a_part_with_another_plan_definition_stops_the_read() {
    let part = of_plan(4, &executions(GROUP, 1));
    let changed = replace(&part, &[("plan_hash", Val::Text("FFFFFFFFFFFFFFFF".into()))]);
    let mut reader = reader(pages(&[part, changed], 500), 500);
    reader.observe().await.unwrap();
    let error = reader.read_page(TelemetryStream::QueryRuntime, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn a_read_that_is_cancelled_between_two_pages_keeps_nothing() {
    let rows = in_parts(6, 3, 6, executions);
    let mut replies = description_rows();
    replies[6] = Ok(vec![Rec::of(&[("plan_id", Val::Int(1_000))])]);
    replies.extend(pages(&rows, 3));
    let budget = CollectionBudget { page_rows: 3, ..Default::default() };
    // Seven reads describe the interval. Each page takes two.
    let io = FakeRead::new(replies).pause_on_query(11);
    let mut reader = history_reader(io, budget, "fixture.invalid".into(), 1433).unwrap();
    reader.observe().await.unwrap();
    let HistoryPage::Page { records, next_cursor: Some(cursor) } =
        reader.read_page(TelemetryStream::QueryRuntime, None).await.unwrap()
    else {
        panic!("the first of several pages")
    };
    assert_eq!(records.len(), 1);
    let read = reader.read_page(TelemetryStream::QueryRuntime, Some(&cursor));
    assert!(tokio::time::timeout(std::time::Duration::from_millis(1), read).await.is_err());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert!(reader.read_page(TelemetryStream::QueryRuntime, Some(&cursor)).await.is_err());
    assert!(reader.recheck().await.is_err());
}

#[tokio::test]
async fn waits_that_do_not_fit_one_page_leave_the_runtime_rows_usable_and_name_the_gap() {
    let runtime = in_parts(3, 3, 30, executions);
    // The third plan has more rows than a page holds.
    let mut waits = in_parts(2, 2, 20, identified_wait);
    waits.extend((0..4).map(|_| of_plan(3, &identified_wait(GROUP, 5))));
    for setting in ["ON", "OFF"] {
        let mut replies = pages(&runtime, 3);
        replies.extend([Ok(vec![pressure()]), Ok(waits[..4].to_vec())]);
        replies.extend([Ok(vec![pressure()]), Ok(waits[2..].to_vec())]);
        replies.push(Ok(vec![pressure()]));
        let mut closing = closing_rows(0);
        let Ok(options) = &mut closing[0] else { unreachable!() };
        options[0] = replace(&options[0], &[("wait_stats_capture_mode_desc", Val::Text(setting.into()))]);
        replies.extend(closing);
        let mut reader = reader(replies, 3);
        let before = reader.observe().await.unwrap();
        assert_eq!(before.settings.wait_capture, WaitCaptureState::Enabled);
        assert_eq!(drain(&mut reader, TelemetryStream::QueryRuntime).await.values().sum::<u64>(), 30);
        drain(&mut reader, TelemetryStream::QueryWaits).await;
        let reads = reader.query_count();
        assert!(reader.read_page(TelemetryStream::QueryWaits, None).await.is_err(), "the waits have ended");
        assert_eq!(reader.query_count(), reads);
        let after = reader.recheck().await.unwrap().metadata.settings.wait_capture;
        // A setting that changed during the read is reported as it is, and stops the capture.
        let expected = if setting == "ON" { WaitCaptureState::Unavailable } else { WaitCaptureState::Disabled };
        assert_eq!(after, expected);
    }
}

#[tokio::test]
async fn runtime_rows_that_do_not_fit_one_page_still_stop_the_read() {
    let rows = (0..4).map(|_| of_plan(1, &executions(GROUP, 1))).collect::<Vec<_>>();
    let mut reader = reader(vec![Ok(vec![pressure()]), Ok(rows)], 3);
    reader.observe().await.unwrap();
    let error = reader.read_page(TelemetryStream::QueryRuntime, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
}
