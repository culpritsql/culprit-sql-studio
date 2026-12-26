//! A page that was read once, without its waiter: what the incident says about it, and whether the question is asked again.
use super::{
    ActivityWaitFocus, DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCheckpoint, NativeIdentity,
    PageWaitObservation, PageWaitRelation, PageWaitRequestState, PageWaitResolution, actor,
    analyze_diagnostic_page_wait, focus_frame, frame, observe, original_rows, page_record, page_waiter,
};
use crate::telemetry::{FocusedRecipeKind, RecipeSelector};
use culprit_mssql::request_work::page_waits::{PageReadOnce, PageWaitAddress, PageWaitObject, PageWaitRecheck};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;

const READ_AT: &str = "2020-01-01T00:02:01Z";

/// The row that the follow-up leaves behind for the request of the poll.
fn alone(
    focus: &ActivityWaitFocus,
    (request, wait): (PageWaitRequestState, PageWaitRelation),
    resolution: PageWaitResolution,
    table: Option<&str>,
) -> PageWaitObservation {
    let object = table.map(|name| PageWaitObject {
        native: NativeIdentity::new("128"),
        schema: "dbo".into(),
        name: name.into(),
        index_name: None,
    });
    let page = PageWaitAddress { database_id: 5, file_id: 1, page_id: 99 };
    let seen_at = focus.participant().original_observed_at.clone();
    let read = resolution == PageWaitResolution::ReadOnce;
    PageWaitObservation {
        source: culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id.into(),
        observed_from: "2020-01-01T00:02:00Z".into(),
        observed_until: "2020-01-01T00:02:02Z".into(),
        request: focus.participant().original.clone(),
        task_wait: None,
        before_check: Some(PageWaitRecheck { observed_at: "2020-01-01T00:02:00Z".into(), request, wait }),
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resource: focus.resource.clone(),
        observed_address: Some(page),
        resolution,
        target: None,
        index_operations: None,
        read_once: read.then(|| PageReadOnce::new(page, seen_at, READ_AT.into(), object)),
    }
}

/// The incident after a question that found the request in this state, and the checkpoint that the next poll starts from.
fn after(
    found: (PageWaitRequestState, PageWaitRelation),
    resolution: PageWaitResolution,
    table: Option<&str>,
) -> DiagnosticCheckpoint {
    let first = observe(&frame(1, vec![actor()], true), None);
    let focus = first.focuses[0].1.page_wait().unwrap().clone();
    let page = alone(&focus, found, resolution, table);
    assert!(page.is_valid(), "{found:?} {resolution:?}");
    let (source, input, rows) = focus_frame(focus, found.0, found.1, vec![page]);
    let records = rows.iter().map(|(_, page)| page_record(page)).collect::<Vec<_>>();
    let rows = original_rows(&rows, &records);
    let at = "2020-01-01T01:00:00Z";
    analyze_diagnostic_page_wait(&source, &input, &rows, &first.checkpoint, at, None, None).unwrap().checkpoint
}

#[test]
fn a_page_whose_wait_is_over_is_shown_and_asked_about_again() {
    let gone = (PageWaitRequestState::Missing, PageWaitRelation::Unqualified);
    let moved_on = (PageWaitRequestState::SameStatement, PageWaitRelation::NoLongerObserved);
    for (found, resolution, table) in [
        (gone, PageWaitResolution::ReadOnce, Some("orders")),
        (gone, PageWaitResolution::ReadOnce, None),
        (moved_on, PageWaitResolution::ReadOnce, Some("orders")),
        (gone, PageWaitResolution::Unavailable, None),
    ] {
        let checkpoint = after(found, resolution, table);
        let episode = &checkpoint.episodes[0];
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved, "{found:?} {resolution:?}");
        assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
        assert!(episode.report.is_some(), "the incident keeps what was read");
        let next = observe(&frame(3, vec![page_waiter("70", 5)], true), Some(&checkpoint));
        assert_eq!(next.checkpoint.episodes[0].analysis, DiagnosticAnalysisStatus::Pending);
        let page_wait = RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait));
        assert_eq!(
            next.checkpoint.episodes[0].native_primary_questions(),
            [Some(page_wait), None],
            "nobody knows a page"
        );
        let [(_, focus)] = next.focuses.as_slice() else { panic!("the next request that waits is asked about") };
        assert_eq!(focus.page_wait().unwrap().participant.original.key.session.id, "70");
        assert!(focus.cannot_wait(&next.checkpoint.episodes[0]), "this wait can end at any moment too");
    }
}

#[test]
fn a_page_that_is_known_while_its_request_waits_starts_no_second_question() {
    let gone = (PageWaitRequestState::Missing, PageWaitRelation::Unqualified);
    let waits = (PageWaitRequestState::SameStatement, PageWaitRelation::OriginalObserved);
    let known = after(waits, PageWaitResolution::ReadOnce, Some("orders"));
    let episode = &known.episodes[0];
    assert_eq!((episode.analysis, &episode.issue), (DiagnosticAnalysisStatus::Analyzed, &None));
    for (found, resolution, issue) in [
        (waits, PageWaitResolution::ReadOnce, DiagnosticAnalysisIssue::EvidenceUnavailable),
        (waits, PageWaitResolution::PermissionDenied, DiagnosticAnalysisIssue::EvidenceUnavailable),
        (gone, PageWaitResolution::PermissionDenied, DiagnosticAnalysisIssue::EvidenceUnavailable),
        (gone, PageWaitResolution::OutsideDatabase, DiagnosticAnalysisIssue::Unsupported),
        (gone, PageWaitResolution::Unsupported, DiagnosticAnalysisIssue::Unsupported),
        (waits, PageWaitResolution::Limit, DiagnosticAnalysisIssue::BudgetExhausted),
    ] {
        let unknown = after(found, resolution, None);
        let episode = &unknown.episodes[0];
        assert_eq!(
            (episode.analysis, &episode.issue),
            (DiagnosticAnalysisStatus::Partial, &Some(issue)),
            "{resolution:?}"
        );
        let next = observe(&frame(3, vec![page_waiter("70", 5)], true), Some(&unknown)).checkpoint;
        let after_poll = &next.episodes[0];
        assert_eq!(
            (after_poll.analysis, &after_poll.issue),
            (episode.analysis, &episode.issue),
            "{resolution:?}: the same question gets the same answer"
        );
    }
}
