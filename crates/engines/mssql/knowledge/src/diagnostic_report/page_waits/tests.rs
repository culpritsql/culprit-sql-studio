//! What the answer about one waiter says about the page.
use super::*;
use crate::{
    operations::compiler_receipts::CompilationAdmissionReport,
    read_sources::activity::PAGE_WAIT_TARGETS,
    request_work::page_waits::{NativePageWait, PageReadOnce, PageWaitObject, PageWaitRecheck},
    test_support::{
        activity::ActivitySource,
        page_waits::{hide_object, observation, writer},
    },
};
use culprit_model::{NativeIdentity, StateSourceCoverage};
use culprit_protocol::own_focus::OwnAnswer;

/// The table of page 42, as one check of the request found it.
fn read_once(request: PageWaitRequestState, wait: PageWaitRelation, table: Option<&str>) -> NativePageWait {
    let row = observation();
    let page = row.observed_address.unwrap();
    let object = table.map(|name| PageWaitObject {
        native: NativeIdentity::new("128"),
        schema: "dbo".into(),
        name: name.into(),
        index_name: None,
    });
    let read = PageReadOnce::new(page, "2026-11-13T09:59:30Z".into(), "2026-11-13T10:00:00.5Z".into(), object);
    NativePageWait {
        before_check: Some(PageWaitRecheck { request, wait, ..row.before_check.clone().unwrap() }),
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resolution: PageWaitResolution::ReadOnce,
        target: None,
        read_once: Some(read),
        ..row
    }
}

/// A page that was read after the wait is shown, but the next wait for it is asked about again.
#[test]
fn only_a_page_that_was_read_after_its_wait_leaves_the_question_open() {
    use PageWaitRelation::{OriginalObserved, Unqualified};
    use PageWaitRequestState::{Missing, SameStatement};
    let (writers, context, _) = writer();
    let source = ActivitySource::read(&context, &context.observed_from, 1);
    let result = ActivityWaitFocusResult {
        focus: writers.waiter,
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        source: FocusSourceState::Matched,
        request: Missing,
        wait: Unqualified,
        waiters: None,
    };
    let report = |after_wait| MssqlDiagnosticReport::PageWait {
        observation: writers.page.clone(),
        blocking_contexts: vec![],
        after_wait,
    };
    for (page, said) in [
        (
            read_once(Missing, Unqualified, Some("orders")),
            FocusResult::unresolved(Some(report(true)), Issue::NativeContextGone).with_gaps(),
        ),
        (read_once(SameStatement, OriginalObserved, Some("orders")), FocusResult::analyzed(report(false))),
        (
            read_once(SameStatement, OriginalObserved, None),
            FocusResult::partial(Some(report(false)), Issue::EvidenceUnavailable),
        ),
    ] {
        assert!(page.is_valid());
        assert_eq!(result.mapped_page(&source, &writers.page, &page, vec![]), said);
    }
}

/// The incident says which right is missing, and not only that something is.
#[test]
fn writers_to_a_page_without_a_name_name_the_right_that_shows_it() {
    let (mut focus, context, mut row) = writer();
    let read = StateSourceCoverage::observed(PAGE_WAIT_TARGETS.id.into(), 1, false);
    let moments = [context.observed_from, context.observed_until];
    let snapshot = StateSnapshotDescription::of_rows((), moments, 1, vec![read]).unwrap();
    let issue = |focus: &PageWaitWriterFocus<_>, row: &PageWaitWriterObservation<_>| {
        let receipt = focus.page.clone();
        let report = MssqlDiagnosticReport::PageWaitWriters {
            observation: receipt.clone(),
            page: Box::new(receipt.clone()),
            candidates: focus.candidates.iter().map(|candidate| candidate.parent.clone()).collect(),
            blocking_contexts: vec![],
        };
        (focus.writer_analysis(&snapshot, Some((&receipt, row))), report)
    };
    let (named, report) = issue(&focus, &row);
    assert_eq!(named, FocusResult::partial(Some(report), Issue::EvidenceUnavailable));

    hide_object(&mut focus.target);
    hide_object(row.page.as_mut().unwrap().target.as_mut().unwrap());
    (row.candidates[0].relation, row.candidates[0].binding) = (PageWriterRelation::UnnamedTarget, None);
    let (unnamed, report) = issue(&focus, &row);
    let refusal = SourceRefusal::missing_right(rights::DEFINITION.named);
    assert_eq!(unnamed, FocusResult::partial(Some(report), Issue::Refused { refusal }));
}

/// All of them rest on the same row here, so the row alone can't tell which one is about a page. What a page belonged to
/// after the wait doesn't tell who wrote to it before.
#[test]
fn only_a_page_that_was_found_in_time_leads_on_to_its_writers() {
    let (writers, ..) = writer();
    let row = || writers.page.clone();
    let boxed = || Box::new(row());
    let found =
        |after_wait| MssqlDiagnosticReport::PageWait { observation: row(), blocking_contexts: vec![], after_wait };
    assert_eq!(found(false).leads_on_from(), Some(&row()));
    let admission = CompilationAdmissionReport { observation: row(), gateways: vec![] };
    for last in [
        found(true),
        MssqlDiagnosticReport::PageWaitWriters {
            observation: row(),
            page: boxed(),
            candidates: vec![],
            blocking_contexts: vec![],
        },
        MssqlDiagnosticReport::PageTaskHolders { observation: row(), page: boxed(), parent: boxed() },
        MssqlDiagnosticReport::RequestMemory { observation: row(), peers: vec![], statements: vec![] },
        MssqlDiagnosticReport::CompilationAdmission { report: Box::new(admission) },
    ] {
        assert_eq!(last.leads_on_from(), None, "{last:?}");
    }
}
