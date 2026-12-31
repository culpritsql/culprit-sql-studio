//! PostgreSQL has no read that finds every request with its statement. So a long one asks the read that finds who waits for
//! whom, also if it waits for nobody.
use super::{capture_of, current_references, frames};
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityObservation, ActivityRequestFocus,
    CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticActivityRow, DiagnosticCheckpoint,
    DiagnosticEpisode, DiagnosticFocusPlan, DiagnosticSignal, FocusedRecipeKind, RecipeSelector, SourceObservation,
    TelemetryRecord, analyze_diagnostic_blocking, focus::QuestionStart,
};
use culprit_model::{
    ActivityScopeBasis, DatabaseIdentity, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    SourceContinuity, StateSourceCoverage, UtcInstant,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    plan::{DefinitionPayload, digest},
    sql::redact_sql_for_grammar,
};
use culprit_portable_roster::engine_ids::POSTGRES;
use culprit_postgres_knowledge::family::activity::statement_identity;
use culprit_protocol::{
    ActivityCondition, ActivityPopulation, ActivitySnapshotDescription, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS, RetainedRecord, SourcePartition,
    activity::{BlockingClosureDescription, BlockingClosureStatus, MAX_BLOCKING_DEPTH},
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    diagnostic_revision::AnsweredPart,
};

const STATEMENT: RecipeSelector = RecipeSelector::Focused(FocusedRecipeKind::Blocking);
const PROGRESS: RecipeSelector = RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork);

/// The poll that saw it, what its incident asks about, and the incident.
fn long_request() -> (CollectionDescription, ActivityRequestFocus, DiagnosticCheckpoint) {
    let mut poll = frames::source(1);
    poll.target = DatabaseIdentity::server(POSTGRES, "sample", "fixture.invalid", 5432, None).into();
    poll.partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: POSTGRES,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-lineage"),
            native: NativeIdentity::new("native-member"),
        }),
        epoch: Some("original-native-epoch".into()),
    };
    let mut row = frames::request("42");
    row.key.session.generation = "2026-11-13T09:54:01.000000Z".into();
    let request = row.key.request.as_mut().unwrap();
    (request.id, request.generation) = ("statement".into(), "2026-11-13T09:55:00.000000Z".into());
    let token = statement_identity("42", &row.key.session.generation, "2026-11-13T09:55:00.000000Z");
    row.statement_identity = Some(token);
    row.scope = ActivityScopeBasis::SessionDatabase;
    row.waiting_on_lock = Some(false);
    row.wait = None;
    let reference = frames::references(&poll, std::slice::from_ref(&row)).remove(0);
    let focus = ActivityRequestFocus::from_original(&poll, &row, &reference).unwrap().unwrap();
    let signal = DiagnosticSignal::Activity {
        key: row.key.clone(),
        condition: ActivityCondition::LongRunning,
        policy: ActivityPolicy::default(),
    };
    let seen_at = UtcInstant::parse(&focus.original_observed_at).unwrap();
    let episode = DiagnosticEpisode::start(poll.diagnostic_scope().unwrap(), signal, seen_at, reference).unwrap();
    let before = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: poll.target.clone(),
        input: focus.parent.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode],
    };
    assert!(before.is_valid());
    (poll, focus, before)
}

/// The incident after the read, which found these rows.
fn answered(rows: &[ActivityObservation]) -> DiagnosticEpisode {
    let (poll, focus, before) = long_request();
    let is_there = !rows.is_empty();
    let count = rows.len() as u32;
    let result = ActivityBlockingFocusResult {
        focus,
        chain: Default::default(),
        binding: if is_there { FocusedRequestBinding::Matched } else { FocusedRequestBinding::ParticipantMissing },
        membership: if is_there { FocusedRequestMembership::Observed } else { FocusedRequestMembership::NotObserved },
        request_end: if is_there { BlockingRequestState::SameStatement } else { BlockingRequestState::NotRead },
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::NotRead,
            max_lookups: MAX_BLOCKING_LOOKUPS,
            max_depth: MAX_BLOCKING_DEPTH,
            max_participants: MAX_BLOCKING_PARTICIPANTS,
            missing: None,
        },
    };
    let source = CollectionDescription {
        target: poll.target,
        partition: poll.partition,
        source: "focused-blocking".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_blocking(
            ActivitySnapshotDescription {
                epoch: Some("original-native-epoch".into()),
                database_writable: Some(true),
                observed_from: "2026-11-13T11:00:00Z".into(),
                observed_until: "2026-11-13T11:00:00.2Z".into(),
                at: "2026-11-13T11:00:00.1Z".into(),
                scope: MeasurementScope::Database,
                population: ActivityPopulation::ActiveRequestsOpenTransactionsAndBlockers,
                native_rows: count,
                counted: Default::default(),
                observations: count,
                coverage: StateSourceCoverage::observed("focused-blocking".into(), count, false),
            },
            Box::new(result),
            None,
        ),
    };
    // An answer without a row still has a capture.
    let capture = DiagnosticCaptureRef {
        capture: capture_of("later-focused-blocking-native-read", "2"),
        manifest_sha256: digest(b"later-focused-blocking-manifest").into(),
        source_scope_id: TelemetryRecord::receipt_scope_id(&source).unwrap(),
    };
    let references = current_references(&source, rows);
    let seen = rows.iter().zip(&references);
    let seen: Vec<_> = seen.map(|(observation, reference)| DiagnosticActivityRow { reference, observation }).collect();
    let update = analyze_diagnostic_blocking(&source, &capture, &seen, &before, "2026-11-13T11:00:01Z", None).unwrap();
    update.checkpoint.episodes.into_iter().next().unwrap()
}

/// The recipes that it still asks, and those that find something to ask about this row.
fn asked(case: &DiagnosticEpisode, poll: &CollectionDescription, focus: &ActivityRequestFocus) -> Vec<RecipeSelector> {
    let rows = std::slice::from_ref(&focus.original);
    let whole = ActivityFrameEvidence::from_capture(
        poll,
        &focus.parent.capture_ref(),
        rows.iter().map(|row| (&focus.parent, row)),
    )
    .unwrap();
    let plan = |recipe: &RecipeSelector| match case.question_start(recipe) {
        QuestionStart::WholePoll(_) => case.plan_from_poll(recipe, &whole).unwrap(),
        QuestionStart::OneRow(row) => case.plan_focus(poll, &focus.original, row).unwrap(),
        QuestionStart::LaterRow(_) | QuestionStart::Record(_) => panic!("a poll saw it"),
    };
    case.primary_questions()
        .into_iter()
        .inspect(|recipe| {
            let DiagnosticFocusPlan::Ready(question) = plan(recipe) else { panic!("{recipe:?} asks nothing") };
            assert!(question.is_valid() && case.matches_focus(&question), "{recipe:?}");
            assert_eq!(question.selector(), *recipe);
            assert_eq!(question.request(), Some(focus));
        })
        .collect()
}

/// The row of the request with its text, as the collector keeps it.
fn runs(sql: &str) -> ActivityObservation {
    let mut row = long_request().1.original;
    let roster = culprit_portable_roster::builtin_roster();
    let grammar = crate::test_support::engine(&roster, &POSTGRES).grammar();
    row.statement = DefinitionPayload::from_redacted_text(redact_sql_for_grammar(sql, grammar));
    row
}

#[test]
fn a_long_request_asks_for_its_statement_and_then_only_about_a_copy_how_far_it_is() {
    let (poll, focus, before) = long_request();
    assert_eq!(asked(&before.episodes[0], &poll, &focus), [STATEMENT, PROGRESS]);

    for (sql, more) in [("SELECT sum(total) FROM orders", false), ("/* nightly */ copy orders FROM STDIN", true)] {
        let row = runs(sql);
        let known = answered(std::slice::from_ref(&row));
        let state = if more { DiagnosticAnalysisStatus::Pending } else { DiagnosticAnalysisStatus::Recorded };
        assert_eq!((known.analysis, &known.issue), (state, &None), "{sql}");
        assert!(known.report.is_none(), "it says nothing about who waits for whom");
        let [answer] = known.answers.as_slice() else { panic!("the incident keeps it: {:?}", known.answers) };
        let [says] = answer.adds.as_slice() else { panic!("one session: {answer:?}") };
        assert_eq!((&says.session, says.parts.contains(&AnsweredPart::Text)), (&row.key.session, true), "{sql}");
        if more {
            assert_eq!(asked(&known, &poll, &focus), [PROGRESS]);
        }
    }
}

#[test]
fn a_long_request_without_a_statement_says_why() {
    let without = answered(&[long_request().1.original]);
    assert_eq!(without.issue, Some(DiagnosticAnalysisIssue::EvidenceUnavailable), "it runs, and its text is hidden");
    let gone = answered(&[]);
    assert_eq!(gone.issue, Some(DiagnosticAnalysisIssue::NativeContextGone), "it had ended");
    assert!(without.answers.is_empty() && gone.answers.is_empty());
}
