use super::super::{MssqlReport, page_waits};
use super::redacted_policy;
use crate::dataset::MssqlDataset;
use crate::{
    activity::MssqlActivityPoint,
    diagnostic_report::MssqlDiagnosticReport,
    request_work::page_waits::{
        NativePageWait, PageWaitRelation, PageWaitRequestState, focus::ActivityWaitFocusResult,
        report::activity::PageWaitActivityEvidence,
    },
    test_support::{
        activity::{self, ActivitySource},
        engine,
        page_waits::{self as fixture, SOURCE},
        saved::{Fact, Source, admitted, capture},
    },
};
use culprit_model::{
    NativeIdentity, Roster, SourceState,
    plan::{ActivityClient, DefinitionPayload},
    request_code::{CodeContent, CodeIdentity, CodePhase, RequestCode},
};
use culprit_mssql_portable::{PROFILE, reports::focus::FocusSourceState};
use culprit_protocol::{
    DatasetFields, NativeRecordIdentity,
    activity::{ACTIVITY_SESSIONS_SOURCE, ActivityFrameEvidence},
    own_focus::{DiagnosisRead, ExplainsDiagnosis},
};

fn pages() -> Source {
    let (_, mut context, _) = fixture::writer();
    let times = fixture::snapshot();
    context.observed_from = times.observed_from;
    context.observed_until = times.observed_until;
    Source::new(context, MssqlDataset::PageWaitTargets, SOURCE, 1)
}

#[test]
fn the_diagnosis_identifies_the_waiter_in_its_own_source() {
    let page = fixture::observation();
    let mut source =
        pages().scoped(Fact::PageWaitTargetsScope { database_writable: Some(true), original_activity: None });
    let key = page.key().unwrap();
    let receipt = fixture::reference(NativeRecordIdentity::Operational { source: SOURCE.into(), key: key.clone() }, 0);
    let point = source.row(key, Fact::PageWait(Box::new(page)));
    let report =
        MssqlDiagnosticReport::PageWait { observation: receipt.clone(), blocking_contexts: vec![], after_wait: false };
    let roster = Roster::new([&PROFILE], &[&crate::ID]).unwrap();
    let explain = |source: &Source| {
        let read = DiagnosisRead {
            source,
            rows: vec![(receipt.clone(), &point)],
            position: 0,
            read_complete: true,
            poll: None,
            owner: engine(),
            roster: &roster,
        };
        assert_eq!(read.observations_for(SOURCE).count(), 1);
        assert_eq!(read.observations_for("different-source").count(), 0);
        report.explain(&read)
    };
    let recorded = explain(&source).unwrap();
    assert!(recorded.victim_summary.is_some());
    assert!(!recorded.claims.is_empty());
    source.snapshot.sources[0].source = "different-source".into();
    assert!(explain(&source).is_err());
}

#[test]
fn unpaired_page_waits_keep_all_observations_and_show_only_five_in_the_summary() {
    let mut source = pages();
    source.snapshot.records = 6;
    source.snapshot.sources[0].records = 6;
    let rows = (42..48)
        .map(|id| {
            let mut page = fixture::observation();
            page.request.key.session.id = id.to_string();
            source.row(page.key().unwrap(), Fact::PageWait(Box::new(page)))
        })
        .collect::<Vec<_>>();
    let capture = capture("page");
    let mut read = source.read(&capture, &rows);
    let MssqlReport::PageWaits(report) = page_waits::saved(&read, &admitted()).unwrap() else {
        panic!("expected page waits")
    };
    let shown = page_waits::shown(&report, redacted_policy());
    assert_eq!(shown["entries_retained"], 6);
    assert_eq!(shown["entries"].as_array().unwrap().len(), 5);
    assert!(report.recorded_incident.is_none());

    read.execution = Some(&source.context);
    assert!(page_waits::saved(&read, &admitted()).is_err());
    read.execution = None;
    let identity = NativeIdentity::new("other-session");
    read.rows[0].sample.identity = Some(&identity);
    assert!(page_waits::saved(&read, &admitted()).is_err());
}

#[test]
fn a_focused_wait_must_match_the_recorded_poll_and_the_specific_session() {
    let (writer, _, observation) = fixture::writer();
    let mut focus = writer.waiter;
    let page = *observation.page.unwrap();
    let mut source = pages();
    let poll = ActivitySource::read(&source.context, &focus.participant.original_observed_at, 1);
    let mut original = Source::new(source.context.clone(), MssqlDataset::PageWaitTargets, ACTIVITY_SESSIONS_SOURCE, 1);
    let requests = [focus.participant.original.clone()];
    let receipts = activity::receipts(&poll, &requests);
    original.activity = Some(poll);
    let parent = receipts[0].capture_ref();
    let frame = ActivityFrameEvidence::from_capture(&original, &parent, receipts.iter().zip(&requests)).unwrap();
    focus.participant.parent = receipts[0].clone();
    let result = ActivityWaitFocusResult {
        focus,
        observed_from: source.context.observed_from.clone(),
        observed_until: source.context.observed_until.clone(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        waiters: None,
    };
    assert!(result.accepts_observation(&page));
    assert_independent_waiter(&frame, &result, &page);
    source = source.scoped(Fact::FocusedPageWaitScope { result: Box::new(result) });
    let evidence = |source: &Source, page: &NativePageWait| {
        PageWaitActivityEvidence::from_frame(source, &frame).admit(&[page]).is_ok()
    };
    assert!(evidence(&source, &page));
    let mut changed = source.clone();
    let Some(Fact::FocusedPageWaitScope { result }) = changed.scope.as_deref_mut() else { unreachable!() };
    result.source = FocusSourceState::Changed;
    result.request = PageWaitRequestState::Unverified;
    result.wait = PageWaitRelation::Unqualified;
    assert!(result.is_valid());
    assert!(!evidence(&changed, &page));
    let mut missing = source.clone();
    missing.snapshot.sources[0].source = "other-source".into();
    assert!(!evidence(&missing, &page));
    let mut wrong_type = source.clone();
    wrong_type.snapshot.dataset = DatasetFields::Native(MssqlDataset::PageWaitWriters);
    assert!(!evidence(&wrong_type, &page));
    let mut extra = source.clone();
    extra.snapshot.sources[0].records = 2;
    assert!(!evidence(&extra, &page));
    let mut other_request = page.clone();
    other_request.request.key.session.id = "86".into();
    assert!(!evidence(&source, &other_request));

    let row = |page: NativePageWait| source.row(page.key().unwrap(), Fact::PageWait(Box::new(page)));
    let rows = [row(page)];
    let measured = capture("page");
    let read = source.read(&measured, &rows);
    let wrong = capture("unrelated");
    let mut companions = admitted();
    companions.activity = Some((&parent, &frame));
    let MssqlReport::PageWaits(mut report) = page_waits::saved(&read, &companions).unwrap() else {
        panic!("expected waits")
    };
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert!(report.recorded_incident.is_some());
    assert!(page_waits::saved(&source.read(&parent, &rows), &companions).is_err());
    companions.activity = Some((&wrong, &frame));
    assert!(page_waits::saved(&read, &companions).is_err());
    assert!(page_waits::saved(&source.read(&measured, &[row(other_request)]), &admitted()).is_err());
    assert_statement_context(&mut report);
}

/// A snapshot without a recorded parent can be checked against an independent waiter.
/// In that case the source tells us the clock and the poll tells us which request it was.
fn assert_independent_waiter(
    frame: &ActivityFrameEvidence<'_, MssqlActivityPoint, Source>,
    result: &ActivityWaitFocusResult<MssqlActivityPoint>,
    page: &NativePageWait,
) {
    let source = pages().scoped(Fact::PageWaitTargetsScope { database_writable: Some(true), original_activity: None });
    let original = result.focus.participant();
    let evidence = PageWaitActivityEvidence::Focused { source: &source, original, frame };
    assert!(evidence.admit(&[page]).is_ok());
    let mut other = page.clone();
    other.request.key.session.id = "86".into();
    assert!(evidence.admit(&[&other]).is_err());
    let mut outside = page.clone();
    outside.observed_from = "2026-11-13T10:00:00Z".into();
    assert!(outside.is_valid() && outside.matches_waiter(original));
    assert!(evidence.admit(&[&outside]).is_err());
}

fn assert_statement_context(report: &mut crate::request_work::page_waits::report::PageWaitReport) {
    let sql = |text| DefinitionPayload::sql_with_grammar(text, PROFILE.grammar());
    let incident = report.recorded_incident.as_mut().unwrap();
    incident.sql = sql("SELECT current_request FROM dbo.orders");
    incident.client = Some(ActivityClient { application: Some("inventory-worker".into()), ..Default::default() });
    let mut code = RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new("batch")),
        phase: CodePhase::Running,
        content: CodeContent::Unknown,
    };
    incident.code = Some(code.clone());
    let shown = page_waits::text(report);
    assert!(shown.contains("current_request") && shown.contains("inventory-worker"));
    code.phase = CodePhase::Compiling;
    report.recorded_incident.as_mut().unwrap().code = Some(code.clone());
    assert!(!page_waits::text(report).contains("current_request"));
    code.content = CodeContent::Batch { text: sql("SELECT pending_batch FROM dbo.orders") };
    report.recorded_incident.as_mut().unwrap().code = Some(code);
    let shown = page_waits::text(report);
    assert!(shown.contains("pending_batch") && !shown.contains("current_request"));
}
