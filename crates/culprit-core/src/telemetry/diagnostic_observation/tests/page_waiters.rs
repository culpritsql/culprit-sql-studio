//! What the question about a page asks of everybody who waited for it, and when nobody has to ask for that.
use super::{
    ActivityObservation, ActivityWaitFocus, ActivityWaitFocusResult, CollectionDescription, DefinitionPayload,
    DiagnosticAnalysisIssue, DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEvidenceRef, DiagnosticFocus,
    FocusSourceState, NativeIdentity, PageWaitRelation, PageWaitRequestState, SourceObservation, actor,
    analyze_diagnostic_own_answer, focus_frame, frame, observe,
};
use crate::telemetry::EngineFocus;
use crate::telemetry::{ActivityFrameEvidence, DiagnosticFocusPlan, MssqlDiagnosticFocus};
use culprit_protocol::activity::{AnswerPart, AskedChain, ChainAnswer, ChainAnswers, MissingPart, MissingReason};
use culprit_protocol::collector_diagnostics::WholePoll;

type Poll = (CollectionDescription, DiagnosticCaptureRef, Vec<(DiagnosticEvidenceRef, ActivityObservation)>);

/// Everybody waits for the same page. Each of them runs the statement of its number.
fn poll(minute: u64, page: &str, statements: &[u32]) -> Poll {
    let rows = (60..).zip(statements).map(|(session, statement): (u32, _)| {
        let mut row = actor();
        row.key.session.id = session.to_string();
        row.statement_identity = Some(NativeIdentity::new(format!("statement {statement}")));
        row.query_hash = Some(format!("{statement:016X}"));
        row.wait.as_mut().unwrap().identified_resources[0].native = NativeIdentity::new(page);
        row
    });
    frame(minute, rows.collect(), true)
}

/// The question that this incident plans from its last poll.
fn question(checkpoint: &DiagnosticCheckpoint, poll: &Poll) -> (ActivityWaitFocus, Option<AskedChain>) {
    let [episode] = checkpoint.episodes.as_slice() else { panic!("one page, one incident") };
    let rows = poll.2.iter().map(|(reference, row)| (reference, row));
    let frame = ActivityFrameEvidence::from_capture(&poll.0, &poll.1, rows).unwrap();
    let DiagnosticFocusPlan::Ready(question) = episode.plan_from_poll(WholePoll::Latest, &frame).unwrap() else {
        panic!("the incident still asks about its page")
    };
    assert!(question.is_valid());
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWait { focus, waiters })) = *question
    else {
        panic!("the question is about the page")
    };
    (*focus, waiters)
}

/// The incident after a follow-up that came too late for the page, and that said this about the waiters.
fn answered(
    before: &DiagnosticCheckpoint,
    (focus, asked): &(ActivityWaitFocus, Option<AskedChain>),
    answers: Vec<ChainAnswer>,
    missing: Vec<MissingPart>,
) -> DiagnosticCheckpoint {
    let (request, wait) = (PageWaitRequestState::Missing, PageWaitRelation::Unqualified);
    let (mut source, input, _) = focus_frame(focus.clone(), request, wait, vec![]);
    let SourceObservation::Snapshot {
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result })),
        ..
    } = &mut source.observation
    else {
        panic!("a focused page read")
    };
    let said = asked.as_ref().map(|asked| focus.participant().take_answers(asked, answers, missing));
    result.waiters = said;
    assert!(result.is_valid() && result.answers(asked.as_ref()));
    let at = "2020-01-01T01:00:00Z";
    analyze_diagnostic_own_answer(&source, &input, &[], before, at, None, None).unwrap().checkpoint
}

fn texts((focus, asked): &(ActivityWaitFocus, Option<AskedChain>)) -> Vec<ChainAnswer> {
    let own = culprit_protocol::activity::ChainMember::of(&focus.participant().original);
    let members = std::iter::once(&own).chain(&asked.as_ref().unwrap().members);
    let text = DefinitionPayload::from_redacted_text("UPDATE orders".into());
    members.map(|one| ChainAnswer { statement: text.clone(), ..ChainAnswer::about(one) }).collect()
}

#[test]
fn a_question_about_a_page_names_each_statement_that_waited_for_it() {
    let seen = poll(1, "5:1:99", &[1, 2, 2, 3]);
    let first = observe(&seen, None).checkpoint;
    let (focus, asked) = question(&first, &seen);
    assert_eq!(
        focus.participant().original.key.session.id,
        first.episodes[0].signal.activity_key().unwrap().session.id
    );
    let named = asked.unwrap().members.into_iter().map(|member| member.statement.unwrap().id);
    let own = focus.participant().original.statement_identity.clone().unwrap().id;
    let all = named.chain([own]).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(all.into_iter().collect::<Vec<_>>(), ["statement 1", "statement 2", "statement 3"]);
}

#[test]
fn an_incident_keeps_the_texts_and_does_not_ask_for_them_again() {
    let seen = poll(1, "5:1:99", &[1, 2]);
    let first = observe(&seen, None).checkpoint;
    let asked = question(&first, &seen);
    let known = answered(&first, &asked, texts(&asked), vec![]);
    let episode = &known.episodes[0];
    assert_eq!(episode.answers.len(), 1);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone), "the page is still unknown");
    let late = MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime };
    let unknown = answered(&first, &asked, vec![], vec![late]);
    assert!(unknown.episodes[0].answers.is_empty());
    assert_eq!(
        unknown.episodes[0].issue,
        Some(DiagnosticAnalysisIssue::NativeContextGone),
        "not what became of a text"
    );
    let again = poll(3, "5:1:99", &[1, 2]);
    for (before, asks) in [(&known, false), (&unknown, true)] {
        let next = observe(&again, Some(before)).checkpoint;
        assert_eq!(question(&next, &again).1.is_some(), asks);
    }
}

#[test]
fn the_next_page_asks_only_for_texts_that_nobody_read_a_moment_ago() {
    let seen = poll(1, "5:1:99", &[1, 2]);
    let first = observe(&seen, None).checkpoint;
    let asked = question(&first, &seen);
    let known = answered(&first, &asked, texts(&asked), vec![]);
    for (minute, statements, asks) in [(3, [2, 1], false), (3, [2, 4], true), (4, [2, 1], true)] {
        let mut watched = known.clone();
        watched.episodes.clear();
        let elsewhere = poll(minute, "5:1:200", &statements);
        let next = observe(&elsewhere, Some(&watched)).checkpoint;
        let episode = &next.episodes[0];
        assert!(episode.earlier_texts.is_some(), "the texts that are known stand in the incident at once");
        assert_eq!(question(&next, &elsewhere).1.is_some(), asks, "{minute} {statements:?}");
        assert_eq!(episode.has_every_text, !asks);
    }
}

#[test]
fn a_read_that_does_not_answer_the_question_about_the_waiters_is_refused() {
    let seen = poll(1, "5:1:99", &[1, 2]);
    let first = observe(&seen, None).checkpoint;
    let (focus, asked) = question(&first, &seen);
    let result = |waiters: Option<ChainAnswers>| ActivityWaitFocusResult {
        focus: focus.clone(),
        observed_from: "2020-01-01T00:02:00Z".into(),
        observed_until: "2020-01-01T00:02:02Z".into(),
        source: FocusSourceState::Matched,
        request: PageWaitRequestState::Missing,
        wait: PageWaitRelation::Unqualified,
        waiters,
    };
    let asked = asked.unwrap();
    let said = focus.participant().take_answers(&asked, texts(&(focus.clone(), Some(asked.clone()))), vec![]);
    assert!(result(Some(said.clone())).answers(Some(&asked)) && result(None).answers(None));
    assert!(!result(None).answers(Some(&asked)) && !result(Some(said.clone())).answers(None));
    let stranger = AskedChain { members: vec![], left_out: 0 };
    assert!(!result(Some(said)).answers(Some(&stranger)), "it speaks of somebody whom the question didn't name");
}
