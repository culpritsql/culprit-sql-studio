//! One statement of the follow-up runs into its time limit on a real SQL Server: the one that asks for the texts, while
//! somebody changes a procedure that takes part. The incident still names the session that everybody waits for and says
//! why its statement is missing. The next question gets the statement.

use super::native_mssql_output_retention::{capture, lock_wait, reopen_all, synthesize};
use super::*;
use culprit_core::DerivedIncident;
use culprit_mssql::activity::reads::held::telemetry::participants::MAX_ROW_LOCK_QUERIES;
use culprit_mssql_provider::native_test_support::{LATE_TEXT_HEAD, LateTextFixture, run_late_text_case};
use culprit_native_collector::collector::analytical::test_support::native_capture::OwnedCaptures;
use culprit_native_collector::collector::synthesis::{SynthesisCapture, SynthesisInput};
use culprit_protocol::collector_fleet::ActivityPolicy;
use culprit_protocol::derived_diagnosis::participants::DerivedParticipant;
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
    let policy = ActivityPolicy { blocked_after_ms: 1000, running_after_ms: 1000 };
    let (case, question) = lock_wait(&poll, &waiter, &policy)?;
    let question = CollectionSelection::focused_blocking(Box::new(question));

    fixture.begin_the_change().await?;
    eprintln!("the procedure is being changed, and the follow-up asks for its text");
    let first = capture(&mut captures, &endpoint, question.clone(), cancellation).await;
    fixture.undo_the_change().await?;
    let first = first?;
    let second = capture(&mut captures, &endpoint, question, cancellation).await?;
    fixture.finish().await?;
    for answer in [&first, &second] {
        eprintln!("the follow-up sent {} queries", answer.manifest.source_queries);
        assert!(answer.manifest.source_queries <= MAX_ROW_LOCK_QUERIES);
    }

    let originals = reopen_all(&captures, &[&poll, &first, &second]).await?;
    let [poll, first, second] = originals.captures().collect::<Vec<_>>()[..] else { panic!() };
    let (after_the_first, incident) = incident(&originals, poll, first, case, 996_200).await?;
    let head = head(&incident);
    assert!(head.statements.is_empty(), "the test has to delay this text: {:#?}", head.statements);
    let words = serde_json::to_string(&incident).unwrap();
    assert!(words.contains(TOO_LATE), "nobody reads why the statement is missing: {words}");

    // The next poll asks again, and this time nobody changes the procedure.
    let (_, incident) = self::incident(&originals, poll, second, after_the_first.episode, 996_201).await?;
    let ran = serde_json::to_string(&self::head(&incident).statements).unwrap();
    assert!(ran.contains("page_fixture_select"), "{ran}");
    let words = serde_json::to_string(&incident).unwrap();
    assert!(!words.contains(TOO_LATE), "{words}");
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
