//! Who waits for the log rate or for a worker blocks nobody, so there is no chain. The incident still asks what those
//! involved run.
use super::{
    ActivityObservation, CollectionDescription, DefinitionPayload, DiagnosticAnalysisIssue, DiagnosticCaptureRef,
    DiagnosticCheckpoint, DiagnosticFocus, NativeIdentity, SourceObservation, StateSourceCoverage, actor,
    limits::resource_waiters, observe, request_memory::memory_frame,
};
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityRequestFocus, DiagnosticFocusPlan,
    SessionNativeContext, activity::tests::native_session_context, analyze_diagnostic_blocking,
};
use culprit_model::identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{Counter, ErrorCode};
use culprit_mssql::activity::session_context::MssqlSessionTransaction;
use culprit_protocol::activity::{
    AnswerPart, AskedChain, BlockingClosureDescription, BlockingClosureStatus, ChainAnswer, ChainAnswers, ChainMember,
    MAX_BLOCKING_DEPTH, MissingPart, MissingReason,
};
use culprit_protocol::collector_diagnostics::WholePoll;
use culprit_protocol::{ActivityWaitClass, DiagnosticAnalysisStatus, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS};

/// Three requests that wait for the same.
fn waiting(shortage: ActivityWaitClass) -> Vec<ActivityObservation> {
    let mut rows = resource_waiters(shortage, 60, 3, 1_000);
    for (row, statement) in rows.iter_mut().zip(["insert", "delete", "insert"]) {
        row.statement_identity = Some(NativeIdentity::new(statement));
    }
    rows
}

/// The incident about them, and the question that it plans.
fn asked(rows: Vec<ActivityObservation>) -> (DiagnosticCheckpoint, ActivityRequestFocus, AskedChain) {
    let poll = memory_frame(1, rows, true);
    let opened = observe(&poll, None).checkpoint;
    let [episode] = opened.episodes.as_slice() else { panic!("one shortage, one incident") };
    let rows = poll.2.iter().map(|(reference, row)| (reference, row));
    let all = ActivityFrameEvidence::from_capture(&poll.0, &poll.1, rows).unwrap();
    let DiagnosticFocusPlan::Ready(question) = episode.plan_from_poll(WholePoll::Latest, &all).unwrap() else {
        panic!("somebody has to ask what they run")
    };
    assert!(question.is_valid());
    assert_eq!(DiagnosticFocus::from_selection(&question.activity_selection().unwrap()).as_ref(), Some(&*question));
    let DiagnosticFocus::Blocking { focus, chain } = *question else { panic!("the question that all engines share") };
    (opened, *focus, chain)
}

/// What the read of the texts brought back from the same server. It looked at no session.
fn read(focus: &ActivityRequestFocus, chain: ChainAnswers) -> (CollectionDescription, DiagnosticCaptureRef) {
    let (mut source, mut input, _) = memory_frame(2, vec![], true);
    let SourceObservation::Activity { snapshot, .. } = source.observation else { unreachable!() };
    let mut snapshot = snapshot;
    snapshot.coverage = StateSourceCoverage::observed("focused-blocking".into(), 0, false);
    source.source = "focused-blocking".into();
    source.observation = SourceObservation::focused_blocking(
        snapshot,
        Box::new(ActivityBlockingFocusResult {
            focus: focus.clone(),
            binding: FocusedRequestBinding::Matched,
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::NotRead,
            closure: BlockingClosureDescription {
                status: BlockingClosureStatus::NotRead,
                max_lookups: MAX_BLOCKING_LOOKUPS,
                max_depth: MAX_BLOCKING_DEPTH,
                max_participants: MAX_BLOCKING_PARTICIPANTS,
            },
            chain,
        }),
        None,
    );
    input.source_scope_id = source.captured_range().unwrap().scope_id;
    (source, input)
}

#[test]
fn an_incident_about_the_log_rate_or_about_workers_asks_what_each_of_them_runs() {
    for shortage in [ActivityWaitClass::LogRateGovernance, ActivityWaitClass::WorkerQueue] {
        let (_, focus, chain) = asked(waiting(shortage));
        assert_eq!(focus.original.key.session.id, "60");
        let others = chain.members.iter().map(|one| one.key.session.id.as_str()).collect::<Vec<_>>();
        assert_eq!(others, ["61"], "{shortage:?}: the third runs the same as the first");
    }
}

/// Whoever has written the most can be busy with something else by now, and then waits for nothing.
#[test]
fn the_question_about_the_log_rate_begins_with_whoever_wrote_the_most() {
    let mut writer = actor();
    native_session_context(&mut writer, "running", "2020-01-01T07:00:00.1533333");
    writer.key.session.id = "70".into();
    writer.statement_identity = Some(NativeIdentity::new("rebuild"));
    writer.wait = None;
    let native = writer.session_context.as_mut().and_then(|session| session.native.as_deref_mut());
    let Some(SessionNativeContext::Mssql(native)) = native else { panic!("a session of SQL Server") };
    native.transaction = Some(MssqlSessionTransaction {
        id: "9001".into(),
        began_without_offset: None,
        opened_by_user: Some(true),
        log_bytes: Some(Counter::new(8_589_934_592)),
    });
    let (_, _, chain) = asked(waiting(ActivityWaitClass::LogRateGovernance).into_iter().chain([writer]).collect());
    let others = chain.members.iter().map(|one| one.key.session.id.as_str()).collect::<Vec<_>>();
    assert_eq!(others, ["70", "61"]);
}

#[test]
fn the_answer_about_the_log_rate_is_complete_with_the_texts_and_has_no_report() {
    use DiagnosticAnalysisStatus::{Partial, Recorded, Unresolved};
    let (opened, focus, chain) = asked(waiting(ActivityWaitClass::LogRateGovernance));
    let own = ChainMember::of(&focus.original);
    let text = DefinitionPayload::from_redacted_text("INSERT orders".into());
    let texts = std::iter::once(&own)
        .chain(&chain.members)
        .map(|one| ChainAnswer { statement: text.clone(), ..ChainAnswer::about(one) })
        .collect::<Vec<_>>();
    let missing = |reason| vec![MissingPart { part: AnswerPart::Statements, reason }];
    let denied = ErrorCode::PermissionDenied;
    let refused = DiagnosticAnalysisIssue::SourceUnavailable { code: Some(denied), stopped: None };
    for (answers, missing, state, kept) in [
        (texts, vec![], (Recorded, None), 1),
        (vec![], vec![], (Partial, Some(DiagnosticAnalysisIssue::NativeContextGone)), 0),
        (vec![], missing(MissingReason::NotInTime), (Partial, Some(DiagnosticAnalysisIssue::not_in_time())), 0),
        (vec![], missing(MissingReason::Refused { code: denied }), (Unresolved, Some(refused)), 0),
    ] {
        let (source, input) = read(&focus, focus.take_answers(&chain, answers, missing));
        let at = "2020-01-01T01:00:00Z";
        let update = analyze_diagnostic_blocking(&source, &input, &[], &opened, at, None).unwrap();
        let episode = &update.checkpoint.episodes[0];
        assert_eq!((episode.analysis, episode.issue.clone()), state);
        assert_eq!((episode.answers.len(), episode.report.is_none()), (kept, true), "{state:?}");
    }
}
