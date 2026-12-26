use super::*;
use crate::plan_cache::reads::cached_definitions::fixture::{ranked, row};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use crate::sql_parameter::SqlParameter;
use std::time::Duration;

const QUICK: StreamTime = StreamTime { statement: Duration::from_millis(50), capture: Duration::from_secs(2) };

fn budget() -> CollectionBudget {
    CollectionBudget { statement_timeout_ms: 2_000, total_timeout_ms: 30_000, ..Default::default() }
}

/// The cache has `of` statements, and the ranking names the first `named`.
async fn layout(named: usize, of: i64, budget: &CollectionBudget) -> Layout {
    let rows =
        (0..named).map(|at| ranked(&replace(&row(), &[("plan_handle", Val::Text(format!("0x{:04x}", at + 1)))]), of));
    let mut reader = FakeRead::new(vec![Ok(rows.collect())]);
    BY_RANK.layout(&mut reader, budget, None).await.unwrap().unwrap()
}

fn asked(layout: &Layout) -> usize {
    let Some(query) = BY_RANK.next(layout, 501).unwrap() else { return 0 };
    let [SqlParameter::Text(list)] = query.parameters.as_slice() else { panic!("one list") };
    list.matches("<statement ").count()
}

fn answer(layout: &mut Layout, rows: usize) {
    let context = crate::plan_capture::fixture::test_read_context("app");
    BY_RANK.observe_batch(&[], layout).unwrap();
    for _ in 0..rows {
        let origin = PlanInputOrigin::OriginalCapture { target: &context.target, partition: &context.partition };
        let row = BY_RANK.decode(&row(), layout, origin).unwrap();
        BY_RANK.keep(&row, layout).unwrap();
    }
}

fn part(layout: &Layout) -> Option<(u64, u64)> {
    BY_RANK.part(layout).map(|part| (part.read, part.of))
}

#[tokio::test]
async fn a_cache_that_fits_is_read_to_its_end_and_a_statement_that_left_it_is_no_gap() {
    let budget = budget();
    let mut cache = layout(20, 20, &budget).await;
    assert_eq!(asked(&cache), 16);
    answer(&mut cache, 16);
    assert!(BY_RANK.advance(&mut cache, QUICK, &budget));
    assert_eq!(asked(&cache), 4);
    answer(&mut cache, 3);
    assert!(!BY_RANK.advance(&mut cache, QUICK, &budget));
    assert_eq!((asked(&cache), part(&cache)), (0, None));
    let empty = layout(0, 0, &budget).await;
    assert_eq!((asked(&empty), part(&empty)), (0, None));
}

#[tokio::test]
async fn a_capture_that_ends_early_says_how_many_statements_it_has() {
    let ends = [
        ("more statements than rows", budget(), QUICK, 32, (32, 4_900)),
        ("a slow list", budget(), StreamTime { statement: Duration::from_millis(1_001), ..QUICK }, 32, (16, 4_900)),
        ("no time", budget(), StreamTime { capture: Duration::from_millis(27_001), ..QUICK }, 32, (16, 4_900)),
        ("no queries", CollectionBudget { max_queries: 12, ..budget() }, QUICK, 32, (16, 4_900)),
        ("no pages", CollectionBudget { max_pages: 2, ..budget() }, QUICK, 32, (16, 4_900)),
    ];
    for (why, budget, time, named, expected) in ends {
        let mut cache = layout(named, 4_900, &budget).await;
        loop {
            let rows = asked(&cache);
            answer(&mut cache, rows);
            if !BY_RANK.advance(&mut cache, time, &budget) {
                break;
            }
        }
        assert_eq!(part(&cache), Some(expected), "{why}");
    }
}

#[tokio::test]
async fn the_server_is_asked_for_the_ranking_once_and_for_no_more_than_the_capture_may_keep() {
    let budget = CollectionBudget { max_snapshot_rows: 7, ..budget() };
    let mut reader = FakeRead::new(vec![Ok(vec![ranked(&row(), 1)])]);
    BY_RANK.layout(&mut reader, &budget, None).await.unwrap().unwrap();
    let [call] = reader.calls.as_slice() else { panic!("one query") };
    assert_eq!((call.parameters.as_slice(), call.limit), ([SqlParameter::Integer(7)].as_slice(), 7));
}

#[tokio::test]
async fn a_question_reads_the_statements_that_it_names_and_ranks_nothing() {
    let budget = selected_budget(&CollectionBudget::upper_limits());
    let named = |at: i64| {
        let row = replace(&row(), &[("statement_start_offset", Val::Int(at * 2))]);
        CachedStatementLocator::from(&crate::plan_cache::reads::cached_statements::context(&row).unwrap())
    };
    let mut reader = FakeRead::new(Vec::new());
    let selection = CacheSelection::Statements((0..3).map(named).collect());
    let mut cache = SELECTED.layout(&mut reader, &budget, Some(&selection)).await.unwrap().unwrap();
    assert!(reader.calls.is_empty());
    let query = SELECTED.next(&cache, 33).unwrap().unwrap();
    let CacheSelection::Statements(statements) = &selection else { unreachable!() };
    assert_eq!((query.parameters, query.row_limit), (vec![listed::parameter(statements).unwrap()], 6));
    // One of the three isn't in the cache any more. That is an answer, and there is nothing left to ask.
    answer(&mut cache, 2);
    assert!(!SELECTED.advance(&mut cache, QUICK, &budget));
    assert!(SELECTED.is_whole(&cache) && SELECTED.part(&cache).is_none());
    assert!(SELECTED.next(&cache, 33).unwrap().is_none());
    // No room for the next one: the read has a gap, but the cache has no costliest part that was read.
    cache.room.end();
    assert!(!SELECTED.is_whole(&cache) && SELECTED.part(&cache).is_none());
    for refused in [None, Some(CacheSelection::Statements(Vec::new()))] {
        assert!(SELECTED.layout(&mut reader, &budget, refused.as_ref()).await.is_err());
    }
    assert!(BY_RANK.layout(&mut reader, &budget, Some(&selection)).await.is_err());
    assert!(reader.calls.is_empty());
}
