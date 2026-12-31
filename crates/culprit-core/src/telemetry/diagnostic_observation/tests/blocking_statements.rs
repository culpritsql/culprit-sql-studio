//! A request and its blocker can both disappear in the time it takes to resolve the lock.
use super::{
    CaptureIdentity, CaptureRevision, CollectionDescription, DefinitionPayload, DiagnosticAnalysisStatus,
    DiagnosticCaptureRef, DiagnosticCheckpoint, DiagnosticEpisode, DiagnosticFocus, MssqlDataset, NativeDataset,
    SnapshotDataset, SourceObservation, StateSnapshotDescription, actor, analyze_diagnostic_own_answer, digest,
    limits::lock_waiters,
    observe,
    request_memory::{Poll, qualified_frame},
};
use crate::{
    facts::MssqlFact,
    telemetry::{
        ActivityFrameEvidence, ActivityRequestFocus, DiagnosticFocusPlan, EngineFocus, FocusedRecipeKind,
        MssqlDiagnosticFocus, RecipeSelector, SessionNativeContext, is_proven,
    },
};
use culprit_mssql::activity::blocking::statements::{BlockingStatements, SOURCE};
use culprit_mssql::request_work::mssql_request_statement_identity;
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::activity::{
    ACTIVITY_SESSIONS_SOURCE, AnswerPart, AskedChain, ChainAnswer, ChainAnswers, ChainMember, MissingPart,
    MissingReason,
};

const MODULE: &str = "03000500E1A3B20E";
const CLIENT: &str = "020000004B6C2D11";
const HOLDER: &str = "02000000D4E561A2";

fn polling() -> Poll {
    waiting(Some(CLIENT), Some(HOLDER))
}

/// Session 42 waits for 51. A different request, 73, has client SQL in the very same poll.
fn waiting(waiter: Option<&str>, blocker: Option<&str>) -> Poll {
    let mut rows = lock_waiters(42, 1, 30_000);
    let mut unrelated = actor();
    unrelated.key.session.id = "73".into();
    unrelated.wait = None;
    rows.push(unrelated);
    for ((row, handle), id) in rows.iter_mut().zip([waiter, blocker, Some("02000000AB123456")]).zip(["A", "B", "C"]) {
        row.statement_identity = handle.map(|handle| mssql_request_statement_identity(handle, 0, -1, 5).unwrap());
        row.query_hash = Some(id.repeat(16));
        row.session_context = Some(Box::new(culprit_mssql::test_support::long_request::session(
            &row.key,
            None,
            SessionNativeContext::Mssql,
        )));
    }
    qualified_frame(ACTIVITY_SESSIONS_SOURCE, Some(true), 1, rows, true)
}

fn frame(poll: &Poll) -> ActivityFrameEvidence<'_> {
    ActivityFrameEvidence::from_capture(&poll.0, &poll.1, poll.2.iter().map(|(receipt, row)| (receipt, row))).unwrap()
}

fn question(episode: &DiagnosticEpisode, recipe: &RecipeSelector, poll: &ActivityFrameEvidence<'_>) -> DiagnosticFocus {
    let plan = episode.plan_from_poll(recipe, poll).unwrap();
    let DiagnosticFocusPlan::Ready(asked) = plan else { panic!("expected a question for {recipe:?}: {plan:?}") };
    *asked
}

fn statements() -> RecipeSelector {
    RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::BlockingStatements))
}

fn locks() -> RecipeSelector {
    RecipeSelector::Focused(FocusedRecipeKind::Blocking)
}

fn captured(question: &DiagnosticFocus, partial: bool) -> (CollectionDescription, DiagnosticCaptureRef) {
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::BlockingStatements { focus, chain })) =
        question
    else {
        panic!("expected a statement question")
    };
    let [member] = chain.members.as_slice() else { panic!("only the blocker") };
    let mut answers = vec![ChainAnswer {
        statement: DefinitionPayload::from_redacted_text("UPDATE items SET amount = ?".into()),
        ..ChainAnswer::about(member)
    }];
    let mut missing = vec![];
    if partial {
        missing.push(MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime });
    } else {
        answers.push(ChainAnswer {
            statement: DefinitionPayload::from_redacted_text("SELECT amount FROM items".into()),
            ..ChainAnswer::about(&ChainMember::of(&focus.original))
        });
    }
    let result = BlockingStatements {
        focus: (**focus).clone(),
        asked: chain.clone(),
        observed_from: "2020-01-01T00:01:02Z".into(),
        observed_until: "2020-01-01T00:01:03Z".into(),
        statements: ChainAnswers { left_out: chain.left_out, answers, missing },
    };
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BlockingStatements)),
        observed_from: result.observed_from.clone(),
        observed_until: result.observed_until.clone(),
        records: 0,
        sources: vec![result.coverage()],
    };
    let fact = MssqlFact::BlockingStatementsScope { result: Box::new(result) };
    let source = CollectionDescription::of_read(
        focus.target.clone(),
        focus.partition.clone(),
        SOURCE,
        SourceObservation::engine_snapshot(snapshot, fact),
    );
    let input = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "blocking-statements".into(),
            revision: Some(CaptureRevision {
                outbox_id: "owned-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "20".into(),
            }),
        },
        manifest_sha256: digest(b"sealed statements").into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    (source, input)
}

#[test]
fn only_a_readable_participant_can_justify_the_early_lookup() {
    for (waiter, blocker, can_read) in [
        (Some(MODULE), Some(MODULE), false),
        (Some(MODULE), None, false),
        (None, None, false),
        (Some(MODULE), Some(HOLDER), true),
        (Some(CLIENT), Some(MODULE), true),
    ] {
        let poll = waiting(waiter, blocker);
        let frame = frame(&poll);
        let checkpoint = observe(&poll, None).checkpoint;
        let episode = &checkpoint.episodes[0];
        let early = episode.plan_from_poll(&statements(), &frame).unwrap();
        if can_read {
            let DiagnosticFocusPlan::Ready(asked) = early else { panic!("expected participant SQL") };
            assert!(is_proven(asked.as_ref(), &frame, None).unwrap());
        } else {
            assert_eq!(early, DiagnosticFocusPlan::NotRequired);
        }
        let context = question(episode, &locks(), &frame);
        let (parent, waiter) = &poll.2[0];
        assert!(context.matches_parent(&poll.0, waiter, parent));
        let DiagnosticFocus::Blocking { chain, .. } = context else { panic!("lock investigation") };
        assert_eq!(chain.members, [ChainMember::of(&poll.2[1].1)]);
    }
}

#[test]
fn the_first_read_saves_sql_without_finishing_the_investigation_even_across_a_restart() {
    let poll = polling();
    let frame = frame(&poll);
    let checkpoint = observe(&poll, None).checkpoint;
    let original = &checkpoint.episodes[0];
    assert_eq!(original.primary_questions(), [statements(), locks()]);
    let asked = question(original, &statements(), &frame);
    assert!(asked.cannot_wait(original) && is_proven(&asked, &frame, None).unwrap());
    for partial in [true, false] {
        let (source, input) = captured(&asked, partial);
        let update = analyze_diagnostic_own_answer(
            &source,
            &input,
            &[],
            &checkpoint,
            "2020-01-01T01:00:00Z",
            None,
            Some(&frame),
        )
        .unwrap();
        let saved = serde_json::to_vec(&update.checkpoint).unwrap();
        let restored: DiagnosticCheckpoint = serde_json::from_slice(&saved).unwrap();
        let episode = &restored.episodes[0];
        assert_eq!(episode.first, original.first);
        assert_eq!(episode.latest, original.latest);
        assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Pending);
        assert_eq!(episode.issue.as_ref().is_some_and(|issue| issue.is_not_in_time()), partial);
        assert_eq!(episode.answers.len(), 1);
        assert_eq!(episode.answers[0].capture, input);
        assert!(episode.has_owed_question());
        assert_eq!(episode.primary_questions(), [locks()]);
        let context = question(episode, &locks(), &frame);
        assert!(!context.cannot_wait(episode));
        let DiagnosticFocus::Blocking { focus, chain } = context else { panic!("deferred lock read") };
        assert_eq!(chain.members.len(), 1);
        assert_eq!(chain.members[0].key.session.id, "51");
        assert!(chain.already_has_text(&chain.members[0]));
        assert_eq!(chain.already_has_text(&ChainMember::of(&focus.original)), !partial);
    }
}

/// Otherwise an incident would name a session as responsible that nobody saw in its wait.
#[test]
fn an_incident_accepts_only_the_question_who_holds_up_its_own_request() {
    let poll = polling();
    let checkpoint = observe(&poll, None).checkpoint;
    let episode = &checkpoint.episodes[0];
    let DiagnosticFocus::Blocking { focus, chain } = question(episode, &locks(), &frame(&poll)) else { panic!() };
    assert!(episode.matches_blocking_focus(&focus));

    let mut elsewhere = focus.clone();
    elsewhere.parent.source_scope_id = digest(b"another server");
    let mut waits_for_nobody = focus.clone();
    (waits_for_nobody.original.wait, waits_for_nobody.original.waiting_on_lock) = (None, Some(false));
    for (other, why) in [(&elsewhere, "seen on another server"), (&waits_for_nobody, "it waits for nobody")] {
        assert!(other.is_valid() && !episode.matches_blocking_focus(other), "{why}");
    }

    let asks = |focus: &ActivityRequestFocus, chain| DiagnosticFocus::Blocking { focus: focus.clone().into(), chain };
    let itself = AskedChain::of([ChainMember::of(&focus.original)]);
    assert!(asks(&focus, chain.clone()).is_valid());
    assert!(!asks(&focus, itself).is_valid(), "nobody waits for himself");
    assert!(!asks(&waits_for_nobody, chain).is_valid(), "no chain begins with a request that waits for nobody");
}

#[test]
fn a_genuine_request_outside_the_wait_cannot_replace_the_blocker_in_a_question_or_its_answer() {
    let poll = polling();
    let frame = frame(&poll);
    let checkpoint = observe(&poll, None).checkpoint;
    let mut asked = question(&checkpoint.episodes[0], &statements(), &frame);
    let DiagnosticFocus::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::BlockingStatements { chain, .. })) =
        &mut asked
    else {
        panic!("statement question")
    };
    chain.members[0] = ChainMember::of(&poll.2[2].1);
    assert!(!is_proven(&asked, &frame, None).unwrap());
    let (source, input) = captured(&asked, true);
    for proof in [Some(&frame), None] {
        assert!(
            analyze_diagnostic_own_answer(&source, &input, &[], &checkpoint, "2020-01-01T01:00:00Z", None, proof,)
                .is_err()
        );
    }
}
