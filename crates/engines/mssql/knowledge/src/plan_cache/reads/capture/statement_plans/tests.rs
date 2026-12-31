use super::*;
use crate::plan_cache::reads::cached_definitions::listed;
use crate::plan_cache::reads::statement_plans::fixture::{locator, row};
use crate::session::scripted::FakeRead;

fn named(count: u32) -> CacheSelection {
    let statement = |at| CachedStatementLocator { statement_start_bytes: at * 2, ..locator() };
    CacheSelection::Statements((0..count).map(statement).collect())
}

fn keep(layout: &mut Layout, place: i64) -> bool {
    let context = crate::plan_capture::fixture::test_read_context("app");
    let origin = PlanInputOrigin::OriginalCapture { target: &context.target, partition: &context.partition };
    let found = StatementPlans.decode(&row(place), layout, origin).unwrap();
    StatementPlans.keep(&found, layout).unwrap()
}

#[tokio::test]
async fn one_query_asks_for_the_runs_of_every_statement_of_the_question_and_one_for_its_plan() {
    let budget = budget(&CollectionBudget::upper_limits());
    let mut reader = FakeRead::new(vec![Ok(Vec::new())]);
    let mut layout = StatementPlans.layout(&mut reader, &budget, Some(&named(3))).await.unwrap().unwrap();
    let [runs] = reader.calls.as_slice() else { panic!() };
    assert!(runs.sql.contains("sys.dm_exec_query_stats"));
    assert_eq!((&runs.parameters, runs.limit), (&vec![listed::parameter(&layout.asked).unwrap()], 3));
    let query = StatementPlans.next(&layout, 33).unwrap().unwrap();
    assert_eq!((query.parameters, query.row_limit), (statement_plans::parameters(&layout.asked).unwrap(), 3));
    // The server has removed the plan of the one in the middle. That is an answer, and there is nothing left to ask.
    assert!(keep(&mut layout, 0) && keep(&mut layout, 2));
    assert!(StatementPlans.part(&layout).is_none());
    for refused in [None, Some(named(0)), Some(named(17))] {
        assert!(StatementPlans.layout(&mut reader, &budget, refused.as_ref()).await.is_err());
    }
}

#[tokio::test]
async fn a_plan_without_room_leaves_a_gap_and_the_others_stay() {
    let budget = CollectionBudget { max_pages: 2, page_rows: 1, ..budget(&CollectionBudget::default()) };
    let mut reader = FakeRead::new(vec![Ok(Vec::new())]);
    let mut layout = StatementPlans.layout(&mut reader, &budget, Some(&named(2))).await.unwrap().unwrap();
    assert!(keep(&mut layout, 0) && StatementPlans.part(&layout).is_none());
    assert!(!keep(&mut layout, 1));
    assert_eq!(StatementPlans.part(&layout), Some(SourcePart::FirstRows { of: None }));
}
