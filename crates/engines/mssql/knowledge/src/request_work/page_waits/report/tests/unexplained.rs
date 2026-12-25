//! A page wait that only the activity poll has seen.
use crate::{
    activity::MssqlActivityPoint,
    diagnostic_signal::MssqlDiagnosticSignal,
    request_work::page_waits::report::incident::unexplained,
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::{holder, waiting},
        request_memory::context,
    },
};
use culprit_model::{Counter, ErrorCode, NativeIdentity, message, t, wait_resources::WaitResourceKind};
use culprit_protocol::{
    DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue, derived_diagnosis::explanation::IncidentExplanation,
};

fn explained(waiter: MssqlActivityPoint) -> String {
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    let signal = MssqlDiagnosticSignal::PageWait {
        key: waiter.key.clone(),
        statement_identity: waiter.statement_identity.clone(),
        code: None,
        resource: waiter.wait.as_ref().unwrap().identified_resources[0].clone(),
    };
    let rows = [waiter];
    let receipts = receipts(&source, &rows);
    let frame = frame(&source, &rows, &receipts, true);
    let explanation: IncidentExplanation<()> =
        unexplained(&frame, &rows[0], &signal, DiagnosticLifecycle::Active, None).unwrap();
    explanation.mechanism.unwrap().render()
}

#[test]
fn only_a_wait_without_a_statement_says_that_its_statement_is_unknown() {
    let unknown = message!("view.page_waits.no_statement").render();
    let mut waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    waiter.statement_identity = None;
    assert!(explained(waiter.clone()).contains(&unknown));
    waiter.statement_identity = Some(NativeIdentity::new("native-handle").qualified("statement_start_offset", "0"));
    assert!(!explained(waiter).contains(&unknown));
}

/// The wait of a task is a fact without its holder too. Only a missing permission is named, and only when it was the reason.
#[test]
fn a_task_without_an_answer_says_what_it_waited_for_and_which_permission_is_missing() {
    let (mut focus, ..) = holder();
    focus.task.wait_duration_ms = Some(Counter::new(1_500));
    let signal = MssqlDiagnosticSignal::from_task(&focus).unwrap();
    let told = |issue: Option<DiagnosticAnalysisIssue>| {
        let explanation: IncidentExplanation<()> = signal.task_point().unwrap().unanswered(issue.as_ref());
        (explanation.victim_summary.unwrap().render(), explanation.mechanism.unwrap().render())
    };
    let refused = |code| DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped: None };
    let right = t!("view.page_holders.missing_right");
    let (wait, open) = told(None);
    let page = &focus.task.resource.native.id;
    let (session, kind) = (focus.task.session_id, &focus.task.wait_type);
    assert_eq!(wait, format!("A task of session {session} waited 1.5 s for page {page} in memory ({kind})."));
    assert_eq!(open, "The cause of this wait is not known yet.");
    let (_, gone) = told(Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert_eq!(gone, "The wait had ended before a follow-up could look at it, so its cause is unknown.");
    assert!(told(Some(refused(ErrorCode::PermissionDenied))).1.contains(&right));
    assert_eq!(told(Some(refused(ErrorCode::Timeout))).1, open);
}
