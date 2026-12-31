//! Which earlier request a waiting task may be shown with.
use super::{Lookup, PageActivity};
use crate::{
    activity::MssqlActivityPoint,
    request_work::page_waits::{MssqlPageTaskWait, NativePageWait},
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::writer,
    },
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    NativeReadContext,
    activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
};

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
    assert_eq!(recorded(&page, elsewhere.clone(), &context), None, "the request ran in another database");
    let mut both = page.clone();
    both.request.scope = ActivityScopeBasis::OtherDatabase;
    assert_eq!(recorded(&both, elsewhere, &context), None, "and it did so all the time");
    let mut coordinator = page.clone();
    coordinator.task_wait = None;
    assert_eq!(recorded(&coordinator, row, &context), None);
}

/// A request can wait for a page while SQL Server names none of its statements. What it ran is known all the same.
#[test]
fn a_recorded_wait_without_a_statement_keeps_the_batch_or_the_procedure() {
    let (page, row, context) = waiting();
    let batch = "UPDATE dbo.orders SET total = 8765 WHERE id = 1";
    let code = |content| {
        Some(RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content,
            phase: CodePhase::Compiling,
        })
    };
    let procedure = CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None);
    let whole = CodeContent::Batch { text: DefinitionPayload::from_redacted_text(batch.into()) };
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    for content in [whole, procedure.clone()] {
        let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let row = MssqlActivityPoint {
            statement_identity: None,
            statement: missing.clone(),
            code: code(content),
            ..row.clone()
        };
        let rows = [row.clone()];
        let receipts = receipts(&source, &rows);
        let frame = frame(&source, &rows, &receipts, true);
        let lookup = Lookup::Focused { waiter: &row.key, resource: Some(&page.resource) };
        let activity = PageActivity { frame: &frame, lookup, grammar: culprit_mssql_portable::PROFILE.grammar };
        let incident = activity.recorded_incident().unwrap();
        assert_eq!(incident.sql, missing);
        match incident.code.unwrap().content {
            CodeContent::Batch { text: DefinitionPayload::Available { text, .. } } => {
                assert!(text.contains("dbo.orders") && !text.contains("8765"), "{text}");
            }
            content => assert_eq!(content, procedure),
        }
        let mut waiting = page.clone();
        (waiting.request.statement_identity, waiting.request.code) = (None, row.code.clone());
        let (recorded, receipt) = waiting.recorded_task_request(&frame).unwrap();
        assert!(activity.recorded_request(recorded, receipt).code.is_some());
    }
}
