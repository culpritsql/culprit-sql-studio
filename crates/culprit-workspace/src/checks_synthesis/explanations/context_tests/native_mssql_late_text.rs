//! The waiter calls a procedure which another session is altering. Its text times out. The idle holder's client batch
//! was already saved, and the lock proof can still be read. The next question gets the procedure's statement too.

use super::native_mssql_output_retention::{capture, capture_from, lock_wait, reopen_all, synthesize};
use super::*;
use crate::registry::mssql_server_tests::FixtureSource;
use culprit_core::DerivedIncident;
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_mssql::activity::reads::held::telemetry::participants::MAX_ROW_LOCK_QUERIES;
use culprit_mssql_provider::native_test_support::{LATE_TEXT_HEAD, LateTextFixture, run_late_text_case};
use culprit_native_collector::collector::analytical::test_support::native_capture::{Captured, OwnedCaptures};
use culprit_native_collector::collector::synthesis::{SynthesisCapture, SynthesisInput};
use culprit_protocol::activity::{AnswerPart, MissingPart, MissingReason};
use culprit_protocol::collector_fleet::ActivityPolicy;
use culprit_protocol::derived_diagnosis::participants::{DerivedActor, DerivedParticipant};
use tokio_util::sync::CancellationToken;

const TOO_LATE: &str = "ran out of time";

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server with CULPRIT_MSSQL_SOURCE_TEST_PORT/PASSWORD"]
async fn owned_mssql_statement_that_comes_too_late_costs_the_incident_only_its_text() {
    run_late_text_case(|mut fixture, cancellation| {
        Box::pin(async move { Box::pin(prove(&mut fixture, &cancellation)).await })
    })
    .await;
}

async fn prove(fixture: &mut LateTextFixture<'_>, cancellation: &CancellationToken) -> culprit_model::Result<()> {
    let endpoint = fixture.endpoint()?;
    let mut captures = OwnedCaptures::new()?;
    let waiter = fixture.start(cancellation).await?;
    let poll = capture(&mut captures, &endpoint, CollectionSelection::plain_activity(), cancellation).await?;
    let policy = ActivityPolicy { blocked_after_ms: 1000, running_after_ms: Some(1000) };
    let (case, _) = lock_wait(&poll, &waiter, &policy)?;
    let question = chain_question(&poll, &case)?;

    fixture.begin_the_change().await?;
    eprintln!("the procedure is being changed, and the follow-up asks for its text");
    let ask = || FixtureSource::about(&endpoint, &case);
    let first = capture_from(&mut captures, ask(), question.clone(), cancellation).await;
    fixture.undo_the_change().await?;
    let first = first?;
    let second = capture_from(&mut captures, ask(), question, cancellation).await?;
    fixture.finish().await?;
    for answer in [&first, &second] {
        eprintln!("the follow-up sent {} queries", answer.manifest.source_queries);
        assert!(answer.manifest.source_queries <= MAX_ROW_LOCK_QUERIES);
    }

    assert_only_the_text_is_late(&first)?;
    let originals = reopen_all(&captures, &[&poll, &first, &second]).await?;
    let [poll, first, second] = originals.captures().collect::<Vec<_>>()[..] else { panic!() };
    let (after_the_first, incident) = incident(&originals, poll, first, case, 996_200).await?;
    assert_holder_batch(&incident);
    let words = serde_json::to_string(&incident).unwrap();
    assert!(words.contains(TOO_LATE), "nobody reads why the statement is missing: {words}");

    // The next poll asks again, and this time nobody changes the procedure.
    let (_, incident) = self::incident(&originals, poll, second, after_the_first.episode, 996_201).await?;
    assert_holder_batch(&incident);
    // When the follow-up sees that exact request again, its row can supply the SQL.
    // The incident must show it even when the chain receipt avoids a duplicate.
    let waiting = incident
        .case
        .participants
        .entries
        .iter()
        .find(|actor| matches!(&actor.actor, Some(DerivedActor::Activity(key)) if key.session == waiter))
        .unwrap();
    let mut recovered = waiting.statements.iter().filter_map(|one| one.statement().sql.whole_text());
    assert!(recovered.any(|sql| sql.contains("page_fixture_select")), "{:#?}", waiting.statements);
    let words = serde_json::to_string(&incident).unwrap();
    assert!(!words.contains(TOO_LATE), "{words}");
    Ok(())
}

/// What the collector asks about this case: the request that waits, and the others of its chain.
fn chain_question(poll: &Captured, case: &DiagnosticEpisode) -> culprit_model::Result<CollectionSelection> {
    let references = (0..poll.records.len()).map(|at| poll.reference(at)).collect::<culprit_model::Result<Vec<_>>>()?;
    let rows = poll.records.iter().zip(&references).map(|(row, reference)| {
        let TelemetryRecord::Activity(observation) = &row.record else { panic!() };
        ActivityFrameRow { observation, reference: Some(reference) }
    });
    let frame = ActivityFrameEvidence::new(poll.source()?, &rows.collect::<Vec<_>>(), true)?;
    let DiagnosticFocusPlan::Ready(question) = case.plan_from_poll(
        &culprit_core::telemetry::RecipeSelector::Focused(culprit_core::telemetry::FocusedRecipeKind::Blocking),
        &frame,
    )?
    else {
        panic!()
    };
    let DiagnosticFocus::Blocking { chain, .. } = question.as_ref() else { panic!() };
    assert_eq!(chain.members.len(), 1, "the question has to name the session with the lock: {chain:#?}");
    Ok(question.activity_selection().unwrap())
}

fn assert_holder_batch(incident: &DerivedIncident) {
    let statements = &head(incident).statements;
    let mut batches = statements.iter().filter_map(|entry| entry.statement().code.as_ref()?.batch()?.whole_text());
    assert!(batches.any(|sql| sql.contains("UPDATE dbo.page_fixture_select")), "{statements:#?}");
}

/// The holder's client batch came before the stalled module read. The lock proof came after it.
fn assert_only_the_text_is_late(answer: &Captured) -> culprit_model::Result<()> {
    let (_, result) = answer.source()?.observation.focused_blocking_result().unwrap();
    assert_eq!(result.chain.missing, [MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime }]);
    let head = result.chain.answers.iter().find(|one| one.key.request.is_none()).unwrap();
    let too_late = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime };
    let waiter = result.chain.answers.iter().find(|one| one.waited_for.is_some()).unwrap();
    assert_eq!(waiter.statement, too_late);
    assert_eq!(head.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing });
    let batch = head.code.as_ref().and_then(|code| code.batch()).and_then(DefinitionPayload::whole_text);
    assert!(batch.is_some_and(|sql| sql.contains("UPDATE dbo.page_fixture_select")), "{head:#?}");
    assert!(head.held.is_some(), "the proof of the lock came after the text: {head:#?}");
    Ok(())
}

/// The case after this answer, and what people read about it.
async fn incident(
    originals: &SynthesisInput,
    poll: &SynthesisCapture,
    answer: &SynthesisCapture,
    case: DiagnosticEpisode,
    sequence: u64,
) -> culprit_model::Result<(DiagnosticRevision, DerivedIncident)> {
    let at = chrono::Utc::now().to_rfc3339();
    let revision = answered_lock_wait(&poll.verified_original()?, &answer.verified_original()?, case, &at);
    let history = history_revision(revision.clone(), sequence).await;
    let mut diagnosis = synthesize(originals, &[&history], &[poll, answer])?;
    diagnosis.validate()?;
    assert_eq!(diagnosis.incidents.len(), 1);
    Ok((revision, diagnosis.incidents.remove(0)))
}

fn head(incident: &DerivedIncident) -> &DerivedParticipant {
    let is_head = |one: &&DerivedParticipant| {
        one.client.as_ref().and_then(|client| client.application.as_deref()) == Some(LATE_TEXT_HEAD)
    };
    let head = incident.case.participants.entries.iter().find(is_head);
    head.unwrap_or_else(|| {
        panic!("the incident doesn't name the session with the lock: {:#?}", incident.case.participants)
    })
}
