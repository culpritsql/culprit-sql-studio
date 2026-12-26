use super::*;
use crate::capture_recipes::DECLARED as READS;
use culprit_protocol::CollectionBudget;

const VIEW: &str = "sys.dm_os_waiting_tasks";

/// The view gets slow just when somebody needs an answer, so whatever still needs it goes through this file.
#[test]
fn nothing_else_reads_the_view_that_gets_slow_when_many_wait_for_a_lock() {
    let mut asked = 0;
    for read in READS {
        for sql in read.sql.templates(&CollectionBudget::default()).unwrap() {
            let views = sql.matches(VIEW).count();
            let guarded = sql.matches(&format!(") FROM sys.dm_os_workers worker WHERE {WAITS}")).count();
            let listed = sql.matches(&format!("\n  FROM {VIEW} WHERE ")).count();
            assert_eq!((views, listed), (guarded, guarded), "{}: {sql}", read.id);
            assert!(views <= 1, "{}: each time costs the same again: {sql}", read.id);
            asked += views;
        }
    }
    assert!(asked > 0);
}

#[test]
fn a_list_that_nobody_asked_for_is_not_taken_for_an_empty_one() {
    let sql = format!("{DECLARED}{}", list(FOR_A_WORKER));
    let place = |text: &str| sql.find(text).unwrap_or_else(|| panic!("{text} in {sql}"));
    assert!(place("@waits_listed bit=0") < place("LIKE N'LCK[_]%')<=256\nBEGIN"));
    assert!(place("LIKE N'LCK[_]%')<=256\nBEGIN") < place(VIEW) && place(VIEW) < place("SET @waits_listed=1"));
    assert!(sql.contains("WHERE wait_type=N'THREADPOOL' OPTION(MAXDOP 1)"));
}

/// A coordinator can wait for its own tasks while one of them waits for a lock.
#[test]
fn a_request_speaks_only_for_its_own_task_and_an_idle_worker_for_none() {
    let sql = of_task();
    assert!(sql.contains("WHEN r.task_address=task.task_address AND r.wait_type IS NOT NULL THEN 'request'"), "{sql}");
    assert!(sql.contains(&format!("WHEN {WAITS} THEN 'worker'")), "{sql}");
    assert!(!sql.contains("ORDER BY"), "a sort needs memory that a busy server may not have: {sql}");
}
