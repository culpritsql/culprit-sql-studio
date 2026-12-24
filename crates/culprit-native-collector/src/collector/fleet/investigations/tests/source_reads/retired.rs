//! The archive takes samples over while questions are planned and asked. What somebody still reads has to stay, and
//! what has left the queue is read from the archive.

use super::archive::{Archive, has_left, open_incidents};
use super::query_history::{fixture_with, retired_episode, two_failed_plans};
use super::*;
use crate::capture_fixtures::diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence};
use crate::collector::fleet::investigations::tests::support::capture_frame;

async fn one_failed_plan(archive: &Archive) -> Runtime {
    let (source, records) = diagnostic_original_evidence(DiagnosticOriginalCase::HistoryException);
    Runtime::from_captured_fixture(fixture_with(Frame { source, records }, Some(&archive.owner)).await).await
}

/// The hour is read again. Its first failed plan has a closed incident by then, and a second plan failed since.
async fn read_again(archive: &Archive, runtime: &mut Runtime) -> DiagnosticEpisode {
    let mut frame = two_failed_plans();
    let SourceObservation::QueryHistory(history) = &mut frame.source.observation else { panic!() };
    let owner = history.acquisition_owner.as_mut().unwrap();
    owner.observed_from = "2020-01-01T12:00:05.000000000Z".into();
    owner.observed_until = "2020-01-01T12:00:06.000000000Z".into();
    let source = frame.source.clone();
    runtime.fixture.backend.activity = frame.clone();
    let sample = capture_frame(&mut runtime.fixture.outbox, frame).await;
    assert_eq!(archive.analyze(runtime).await, 1);
    runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();
    let open = open_incidents(&runtime.fixture.outbox).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].first.capture, sample);
    open.into_iter().next().unwrap()
}

/// The sample of this question continues an earlier incident as well. When its own diagnosis is archived, nobody holds
/// the diagnosis of that earlier incident any more.
#[tokio::test]
async fn a_queued_question_outlives_the_archived_diagnosis_that_its_sample_followed() {
    let archive = Archive::new().await;
    let mut runtime = one_failed_plan(&archive).await;
    let first = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    archive.answer(&mut runtime).await;
    let (earlier, _) = retired_episode(&runtime.fixture.outbox, &first).await;
    let second = read_again(&archive, &mut runtime).await;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());

    archive.take_over(&mut runtime).await;
    assert!(has_left(&runtime, &earlier.capture.observation_id).await);
    assert!(!has_left(&runtime, &second.first.capture.observation_id).await, "the question holds its sample");
    archive.answer(&mut runtime).await;
    let (_, answered) = retired_episode(&runtime.fixture.outbox, &second).await;
    assert_eq!(answered.first, second.first);
}

/// The same, for a question that can't be asked: what the planner writes into the incident reads the sample again.
#[tokio::test]
async fn a_refused_question_is_recorded_after_the_diagnosis_that_its_sample_followed_has_left() {
    use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;
    let archive = Archive::new().await;
    let mut runtime = one_failed_plan(&archive).await;
    let first = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    archive.answer(&mut runtime).await;
    let (earlier, _) = retired_episode(&runtime.fixture.outbox, &first).await;
    let second = read_again(&archive, &mut runtime).await;
    archive.take_over(&mut runtime).await;
    assert!(has_left(&runtime, &earlier.capture.observation_id).await);
    let mut source = runtime.fixture.backend.activity.source.clone();
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.acquisition_owner.as_mut().unwrap().database_writable = Some(false);
    runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();

    assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap());
    let after = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    assert_eq!((&after.id, after.revision.previous()), (&second.id, Some(second.revision)));
    let question = SourceReadQuestion::Mssql(MssqlQuestion::CompilationHistory);
    let state = &after.source_reads.get(question).unwrap().state;
    assert!(
        matches!(state, SourceReadStageState::Deferred { issue } if *issue != DiagnosticAnalysisIssue::EvidenceUnavailable),
        "{state:?}"
    );
}
