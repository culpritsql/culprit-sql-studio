//! A page wait that only the activity poll has seen.
use crate::{
    activity::MssqlActivityPoint,
    diagnostic_signal::MssqlDiagnosticSignal,
    request_work::page_waits::{
        NativePageWait,
        report::{
            explain_observations,
            incident::{unexplained, waiter},
        },
    },
    rights,
    test_support::{
        activity::{ActivitySource, frame, receipts},
        page_waits::{holder, waiting},
        request_memory::context,
        told,
    },
};
use culprit_check_kit::own_signals::{OwnSignal, SeenInPoll, Unexplained};
use culprit_model::{
    Counter, ErrorCode, NativeIdentity, error::SourceRefusal, message, t, wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    DiagnosticLifecycle, activity::ActivityFrameEvidence, collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
};
use std::convert::Infallible;

fn unanswered(issue: Option<&DiagnosticAnalysisIssue>) -> Unexplained<'_> {
    Unexplained { issue, lifecycle: DiagnosticLifecycle::Active }
}

/// What it says without a poll that shows the wait.
fn alone(signal: &MssqlDiagnosticSignal, case: Unexplained<'_>) -> IncidentExplanation {
    signal.unanswered(case, None::<SeenInPoll<'_, Infallible, Infallible, ()>>).unwrap().alone(case)
}

fn explained(waiter: MssqlActivityPoint) -> String {
    told(&incident(waiter))
}

fn incident(waiter: MssqlActivityPoint) -> IncidentExplanation {
    let context = context();
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    let resource = waiter.wait.as_ref().unwrap().identified_resources[0].clone();
    let rows = [waiter];
    let receipts = receipts(&source, &rows);
    let frame = frame(&source, &rows, &receipts, true);
    let seen = SeenInPoll { frame: &frame, request: &rows[0] };
    unexplained(Some(seen), &resource, unanswered(None)).unwrap()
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
    let answered = |issue: Option<DiagnosticAnalysisIssue>| {
        let explanation = alone(&signal, unanswered(issue.as_ref()));
        let cause = told(&explanation);
        (explanation.victim_summary.unwrap().render(), cause)
    };
    let refused = |code| DiagnosticAnalysisIssue::SourceUnavailable { code: Some(code), stopped: None };
    let right = t!("view.page_holders.missing_right");
    let (wait, open) = answered(None);
    let page = &focus.task.resource.native.id;
    let (session, kind) = (focus.task.session_id, &focus.task.wait_type);
    assert_eq!(wait, format!("A task of session {session} waited 1.5 s for page {page} in memory ({kind})."));
    assert_eq!(open, "The cause of this wait is not known yet.");
    let (_, gone) = answered(Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert_eq!(gone, "The wait had ended before a follow-up could look at it, so its cause is unknown.");
    let refusal = SourceRefusal::missing_right(rights::PAGE_OWNER.named);
    let named = refusal.message().render();
    assert_eq!(answered(Some(DiagnosticAnalysisIssue::Refused { refusal })).1, format!("{open} {named} {right}"));
    for (right, platform) in
        [("VIEW SERVER PERFORMANCE STATE", "2022+)"), ("VIEW DATABASE STATE", "Azure SQL Database)")]
    {
        let part = named.split(" or ").find(|part| part.contains(right));
        assert!(part.is_some_and(|part| part.contains(platform)), "{right} on {platform}: {named}");
    }
    assert_eq!(answered(Some(refused(ErrorCode::Timeout))).1, open);
}

/// Everybody who needs space in the file waits for such a page, so no table explains it.
#[test]
fn a_page_that_records_free_space_is_named_for_a_request_and_for_a_task() {
    let mut waiter: MssqlActivityPoint = waiting("61", WaitResourceKind::MemoryPage).request;
    let (focus, ..) = holder();
    let mut signal = MssqlDiagnosticSignal::from_task(&focus).unwrap();
    for (page, words) in [("7:1:1", Some("PFS")), ("7:3:2", Some("GAM")), ("7:1:3", Some("SGAM")), ("7:1:4144", None)] {
        waiter.wait.as_mut().unwrap().identified_resources[0].native.id = page.into();
        let MssqlDiagnosticSignal::PageTaskWait { task, .. } = &mut signal else { panic!() };
        task.resource.native.id = page.into();
        let of_task = alone(&signal, unanswered(None));
        for told in [explained(waiter.clone()), told(&of_task)] {
            assert_eq!(told.contains("belongs to no table"), words.is_some(), "{page}: {told}");
            assert!(words.is_none_or(|words| told.contains(&format!("{words} page"))), "{page}: {told}");
        }
    }
}

/// More data files spread the waits for such a page in memory. They don't make its file faster.
#[test]
fn only_a_memory_wait_for_a_space_page_of_tempdb_says_what_to_change() {
    let general = message!("view.page_waits.unexplained.action").render();
    for (kind, page, is_known) in [
        (WaitResourceKind::MemoryPage, "2:1:1", true),
        (WaitResourceKind::MemoryPage, "7:1:1", false),
        (WaitResourceKind::MemoryPage, "2:1:4144", false),
        (WaitResourceKind::PageIo, "2:1:1", false),
    ] {
        let mut waiter: MssqlActivityPoint = waiting("61", kind).request;
        waiter.wait.as_mut().unwrap().identified_resources[0].native.id = page.into();
        let explanation = incident(waiter);
        let action = explanation.action.unwrap().render();
        assert_eq!(action.contains("tempdb data files"), is_known, "{kind:?} {page}: {action}");
        assert_eq!(action == general, !is_known, "{kind:?} {page}: {action}");
        assert_eq!(explanation.verify.is_some(), is_known, "{kind:?} {page}");
    }
}

/// An incident with an answer has no other sentence that says it.
#[test]
fn an_incident_with_an_answer_still_says_who_waited() {
    let said = |row: &NativePageWait, key: &str| {
        let report = explain_observations::<_, _, ()>(&[row], None, None).unwrap();
        let no_poll = None::<&ActivityFrameEvidence<'_, MssqlActivityPoint, ActivitySource>>;
        waiter(report, &[row], key, no_poll).victim_summary.map(|said| said.render())
    };
    let request: NativePageWait = waiting("61", WaitResourceKind::MemoryPage);
    let sentence = said(&request, &request.key().unwrap());
    assert_eq!(sentence.as_deref(), Some("Session 61 waited 1 ms for page 7:1:4144 in memory (PAGELATCH_EX)."));
    assert_eq!(said(&request, "another page"), None);

    let (.., observation) = holder();
    let task = observation.page.unwrap();
    let sentence = said(&task, &task.key().unwrap());
    assert_eq!(
        sentence.as_deref(),
        Some("A task of session 42 waited 1.0 s for page 5:1:42 in memory (PAGELATCH_EX).")
    );
}
