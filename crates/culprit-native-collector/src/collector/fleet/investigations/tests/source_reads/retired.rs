//! The archive takes samples over while questions are planned and asked. What somebody still reads has to stay, and
//! what has left the queue is read from the archive.

use super::archive::{Archive, has_left, open_incidents, still_read};
use super::query_history::{fixture_with, retired_episode, two_failed_plans};
use super::*;
use crate::capture_fixtures::diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence};
use crate::collector::diagnostics::resolve_evidence;
use crate::collector::fleet::investigations::tests::support::capture_frame;
use culprit_model::error_detail::DeliveryProblem;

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

/// The archive may take the sample over at any point between the planner's first look and the queued question.
#[tokio::test]
async fn a_sample_that_leaves_while_its_question_is_planned_costs_neither_the_question_nor_the_process() {
    for step in 0..24 {
        let archive = Archive::new().await;
        let mut runtime = one_failed_plan(&archive).await;
        let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
        let archived = archive.acknowledge(&mut runtime).await;
        let delivery = runtime.fixture.outbox.delivery();
        // Both sides wait on one first-in, first-out lock, so the sample leaves after this many steps of the planner.
        let (enrolled, ()) = tokio::join!(runtime.try_enroll(Some(&archive.store)), async {
            for _ in 0..step {
                delivery.status(1, None).await.unwrap();
            }
            for range in archived.values() {
                delivery.evict(range).await.unwrap();
            }
        });
        assert!(enrolled.unwrap_or_else(|error| panic!("step {step}: {error:?}")), "step {step}");
        archive.answer(&mut runtime).await;
        retired_episode(&runtime.fixture.outbox, &incident).await;
    }
}

/// The same while the question is asked and while its answer is diagnosed.
#[tokio::test]
async fn a_sample_that_leaves_while_its_question_is_asked_or_answered_is_still_used() {
    for step in 0..24 {
        let archive = Archive::new().await;
        let mut runtime = one_failed_plan(&archive).await;
        let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
        assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
        let archived = archive.acknowledge(&mut runtime).await;
        let delivery = runtime.fixture.outbox.delivery();
        let ((), ()) = tokio::join!(archive.answer(&mut runtime), async {
            for _ in 0..step * 4 {
                delivery.status(1, None).await.unwrap();
            }
            for range in archived.values() {
                delivery.evict(range).await.unwrap();
            }
        });
        let (_, answered) = retired_episode(&runtime.fixture.outbox, &incident).await;
        assert_eq!(answered.first, incident.first, "step {step}");
    }
}

/// A new sample continues an incident whose diagnosis leaves at any point of the new diagnosis.
#[tokio::test]
async fn an_earlier_incident_that_leaves_while_its_next_sample_is_diagnosed_is_neither_lost_nor_repeated() {
    let mut expected = None;
    for step in 0..32 {
        let archive = Archive::new().await;
        let mut runtime = one_failed_plan(&archive).await;
        let first = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
        assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
        archive.answer(&mut runtime).await;
        let archived = archive.acknowledge(&mut runtime).await;
        let delivery = runtime.fixture.outbox.delivery();
        let (second, ()) = tokio::join!(read_again(&archive, &mut runtime), async {
            for _ in 0..step {
                delivery.status(1, None).await.unwrap();
            }
            for range in archived.values() {
                delivery.evict(range).await.unwrap();
            }
        });
        assert_ne!(second.id, first.id);
        // Each queue numbers its samples itself, so the incident's own ID differs from step to step.
        let found = (second.signal.clone(), second.revision);
        assert_eq!(*expected.get_or_insert_with(|| found.clone()), found, "step {step}");
        assert_eq!(still_read(&runtime.fixture.outbox).await, 0);
    }
}

/// Neither an archive that doesn't answer nor one that has lost or damaged the sample ends the process. Nobody asks a
/// question whose sample can't be checked.
#[tokio::test]
async fn a_question_waits_for_a_silent_archive_and_is_never_asked_about_a_sample_that_no_longer_matches() {
    let faults: [(&str, fn(&Archive)); 3] = [
        ("silent", |archive| archive.blobs.set_silent(true)),
        ("lost", |archive| archive.blobs.lose_payloads()),
        ("damaged", |archive| archive.blobs.damage_payloads()),
    ];
    for (name, fail) in faults {
        let mut archive = Archive::new().await;
        let mut runtime = one_failed_plan(&archive).await;
        let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
        archive.take_over(&mut runtime).await;
        fail(&archive);
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap(), "{name}");
        assert_eq!(still_read(&runtime.fixture.outbox).await, 0, "{name}");
        archive.blobs.set_silent(false);
        runtime = archive.restart(runtime).await;
        assert_eq!(open_incidents(&runtime.fixture.outbox).await, std::slice::from_ref(&incident), "{name}");
        assert_eq!(runtime.try_enroll(Some(&archive.store)).await.unwrap(), name == "silent", "{name}");
        if name == "silent" {
            archive.answer(&mut runtime).await;
            retired_episode(&runtime.fixture.outbox, &incident).await;
        } else {
            assert_eq!(runtime.native_calls(), [0; 5], "{name}");
        }
    }
}

/// The archive of another collector has no say here, and a stopped planner leaves nothing behind.
#[tokio::test]
async fn neither_another_archive_nor_a_stopped_process_leaves_a_question_or_a_held_sample() {
    let (mut archive, other) = (Archive::new().await, Archive::new().await);
    let mut runtime = one_failed_plan(&archive).await;
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    archive.take_over(&mut runtime).await;
    let refused = runtime.try_enroll(Some(&other.store)).await.unwrap_err();
    assert_eq!(refused.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::DestinationChanged)));
    assert_eq!(still_read(&runtime.fixture.outbox).await, 0);

    // The process ends between the read and the end of its step.
    let outbox = &mut runtime.fixture.outbox;
    let stop = CancellationToken::new();
    resolve_evidence(outbox, "saved-source", &incident.first, Some(&archive.store), &stop).await.unwrap().unwrap();
    assert_eq!(still_read(outbox).await, 1);
    let mut runtime = archive.restart(runtime).await;
    assert_eq!(still_read(&runtime.fixture.outbox).await, 1);
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    assert_eq!(still_read(&runtime.fixture.outbox).await, 0);
    archive.answer(&mut runtime).await;
    retired_episode(&runtime.fixture.outbox, &incident).await;
}
