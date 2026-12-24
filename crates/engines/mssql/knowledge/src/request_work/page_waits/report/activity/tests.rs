//! Which earlier request a waiting task may be shown with.
use crate::{
    activity::MssqlActivityPoint,
    request_work::page_waits::{MssqlPageTaskWait, NativePageWait},
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::writer,
    },
};
use culprit_model::{ActivityKey, ActivityScopeBasis, NativeIdentity};
use culprit_protocol::NativeReadContext;

/// A parallel task of session 42 waits for a page, beside the request as an earlier read recorded it.
fn waiting() -> (NativePageWait, MssqlActivityPoint, NativeReadContext) {
    let (focus, context, observation) = writer();
    let mut page = *observation.page.unwrap();
    page.task_wait = Some(MssqlPageTaskWait {
        observed_at: page.observed_from.clone(),
        session_id: 42,
        request_id: 0,
        execution_context_id: 3,
        task_address: "00000000ABCDEF01".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: None,
        resource: page.resource.clone(),
        resource_address: None,
        blocking_task_address: None,
        blocking_session_id: None,
        blocking_execution_context_id: None,
    });
    (page, focus.waiter.participant.original, context)
}

/// The request that this read of the sessions recorded for the task.
fn recorded(page: &NativePageWait, row: MssqlActivityPoint, context: &NativeReadContext) -> Option<ActivityKey> {
    let rows = [row];
    let source = ActivitySource::read(context, &context.observed_from, 1);
    let receipts = receipts(&source, &rows);
    let frame = frame(&source, &rows, &receipts, true);
    let (row, receipt) = page.recorded_task_request(&frame)?;
    assert_eq!(receipt, &receipts[0]);
    Some(row.key.clone())
}

/// A session starts one statement after another. Its number alone would show the task with somebody else's SQL.
#[test]
fn a_task_is_shown_with_the_sql_of_its_own_statement_only() {
    let (page, row, context) = waiting();
    assert_eq!(recorded(&page, row.clone(), &context), Some(page.request.key.clone()));

    let mut next = row.clone();
    next.statement_identity = Some(NativeIdentity::new("the-next-statement"));
    assert_eq!(recorded(&page, next, &context), None);
    let mut unknown = page.clone();
    unknown.request.statement_identity = None;
    let nameless = MssqlActivityPoint { statement_identity: None, ..row.clone() };
    assert_eq!(recorded(&unknown, nameless, &context), None, "two unknown statements aren't the same one");

    let elsewhere = MssqlActivityPoint { scope: ActivityScopeBasis::OtherDatabase, ..row.clone() };
    assert_eq!(recorded(&page, elsewhere, &context), None, "the request ran in another database");
    let mut coordinator = page.clone();
    coordinator.task_wait = None;
    assert_eq!(recorded(&coordinator, row, &context), None);
}
