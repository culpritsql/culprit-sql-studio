//! The archive takes samples over while questions are planned and asked. What somebody still reads has to stay, and
//! what has left the queue is read from the archive.

use super::archive::{Archive, has_left, open_incidents, still_read};
use super::*;
use crate::capture_fixtures::{clickhouse::clickhouse_repeated_failures, diagnostic_originals::mssql_database_errors};
use crate::collector::diagnostics::resolve_evidence;
use crate::collector::fleet::investigations::tests::{
    recorded::{answered_episode, failed_execution},
    support::{capture_frame, failed_questions},
};
use crate::collector::outbox::pass;
use culprit_protocol::collector_fleet::DiagnosticAnalysisIssue;

/// One sample of ClickHouse, a few minutes after noon. Five inserts of each of these families failed.
fn failed_inserts(families: &[u64], minute: u32) -> Frame {
    let (mut source, records) = clickhouse_repeated_failures(families);
    observed_at(&mut source, minute);
    Frame { source, records }
}

fn observed_at(source: &mut CollectionDescription, minute: u32) {
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.observed_from = format!("2025-01-01T12:{minute:02}:00Z");
    snapshot.observed_until = format!("2025-01-01T12:{minute:02}:01Z");
}

async fn failing(archive: &Archive, families: &[u64]) -> Runtime {
    failed_execution(0, Some(&archive.owner), failed_inserts(families, 1)).await.0
}

/// The first inserts still fail, and others too.
async fn next_sample(archive: &Archive, runtime: &mut Runtime, minute: u32) -> culprit_model::CaptureIdentity {
    let frame = failed_inserts(&[1, 2], minute);
    let source = frame.source.clone();
    runtime.fixture.backend.activity = frame.clone();
    let sample = capture_frame(&mut runtime.fixture.outbox, frame).await;
    assert_eq!(archive.analyze(runtime).await, 1);
    runtime.investigations.bindings.observe("target", &source, &runtime.fixture.backend.revision).unwrap();
    sample
}

/// The next sample, once the question about the first failed inserts has its answer. Their incident goes on, and this is
/// the one of the others.
async fn read_again(archive: &Archive, runtime: &mut Runtime) -> DiagnosticEpisode {
    let sample = next_sample(archive, runtime, 5).await;
    let open = open_incidents(&runtime.fixture.outbox).await;
    let (mut new, known): (Vec<_>, Vec<_>) = open.into_iter().partition(|incident| incident.first.capture == sample);
    assert_eq!((new.len(), known.len()), (1, 1));
    assert!(new[0].has_owed_question() && !known[0].has_owed_question());
    new.remove(0)
}

/// The sample of this question continues an earlier incident as well, whose own diagnosis leaves the queue meanwhile. This
/// ended one process after the other.
#[tokio::test]
async fn a_queued_question_outlives_the_archived_diagnosis_that_its_sample_followed() {
    let mut archive = Archive::new().await;
    let mut runtime = failing(&archive, &[1]).await;
    let first = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    archive.answer(&mut runtime).await;
    let (earlier, _) = answered_episode(&runtime.fixture.outbox, &first).await;
    let second = read_again(&archive, &mut runtime).await;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());

    archive.take_over(&mut runtime).await;
    assert!(has_left(&runtime, &earlier.observation_id).await);
    assert!(!has_left(&runtime, &second.first.capture.observation_id).await, "the question holds its sample");
    for _ in 0..2 {
        runtime = archive.restart(runtime).await;
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap(), "the question is already queued");
    }
    archive.answer(&mut runtime).await;
    let (_, answered) = answered_episode(&runtime.fixture.outbox, &second).await;
    assert_eq!(answered.first, second.first);
}

/// The same, for a question that can't be asked. The archive has taken over everything that came before, so the next
/// sample is the first one that the reason can be saved with.
#[tokio::test]
async fn a_refused_question_is_recorded_after_the_diagnosis_that_its_sample_followed_has_left() {
    let archive = Archive::new().await;
    let mut runtime = failing(&archive, &[1]).await;
    let first = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    archive.answer(&mut runtime).await;
    let (earlier, _) = answered_episode(&runtime.fixture.outbox, &first).await;
    let second = read_again(&archive, &mut runtime).await;
    archive.take_over(&mut runtime).await;
    assert!(has_left(&runtime, &earlier.observation_id).await);
    assert!(has_left(&runtime, &second.first.capture.observation_id).await);
    runtime.fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
    let refused_with = async |runtime: &mut Runtime| {
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap());
        let open = open_incidents(&runtime.fixture.outbox).await;
        open.iter().find(|incident| incident.id == second.id).unwrap().issue.clone()
    };
    let as_before = Some(DiagnosticAnalysisIssue::Queued);
    assert_eq!(refused_with(&mut runtime).await, as_before, "no sample is left that the reason can be saved with");

    next_sample(&archive, &mut runtime, 9).await;
    assert_eq!(refused_with(&mut runtime).await, Some(DiagnosticAnalysisIssue::CostUnqualified));
}

/// The archive may take the sample over at any point between the planner's first look and the queued question.
#[tokio::test]
async fn a_sample_that_leaves_while_its_question_is_planned_costs_neither_the_question_nor_the_process() {
    for step in 0..12 {
        let archive = Archive::new().await;
        let mut runtime = failing(&archive, &[1]).await;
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
        answered_episode(&runtime.fixture.outbox, &incident).await;
    }
}

/// From then on the question holds its sample, and after the answer the diagnosis does, until the archive has that too.
#[tokio::test]
async fn a_sample_stays_until_the_archive_has_what_its_answer_told() {
    let archive = Archive::new().await;
    let mut runtime = failing(&archive, &[1]).await;
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    let sample = &incident.first.capture.observation_id;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    let archived = archive.acknowledge(&mut runtime).await;
    let delivery = runtime.fixture.outbox.delivery();
    let mut tries = 0;
    let archive_worker = async {
        loop {
            assert!(!delivery.evict(&archived[sample]).await.unwrap(), "it left after {tries} tries");
            tries += 1;
        }
    };
    tokio::select! {
        () = archive_worker => {}
        _ = archive.answer(&mut runtime) => {}
    }
    assert!(tries > 10, "only {tries} tries during the question and its diagnosis");
    let (_, answered) = answered_episode(&runtime.fixture.outbox, &incident).await;
    assert_eq!(answered.first, incident.first);

    archive.acknowledge(&mut runtime).await;
    assert!(runtime.fixture.outbox.delivery().evict(&archived[sample]).await.unwrap());
}

/// A new sample continues an incident whose diagnosis leaves at any point of the new diagnosis.
#[tokio::test]
async fn an_earlier_incident_that_leaves_while_its_next_sample_is_diagnosed_is_neither_lost_nor_repeated() {
    let mut expected = None;
    for step in 0..16 {
        let archive = Archive::new().await;
        let mut runtime = failing(&archive, &[1]).await;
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

/// The queue wanted to let go of the sample, and found that the archive has lost it. It keeps the copy for an operator.
#[tokio::test]
async fn a_sample_of_which_only_a_quarantined_copy_is_left_costs_its_question_and_not_the_process() {
    let archive = Archive::new().await;
    let mut runtime = failing(&archive, &[1]).await;
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    let archived = archive.acknowledge(&mut runtime).await;
    let id = &incident.first.capture.observation_id;
    archive.blobs.lose(&format!("ranges/{}.json", archived[id].manifest().range_id));
    let rule = culprit_collector::quarantine::only_copy();
    runtime.fixture.outbox.delivery().quarantine_archive(id, rule).await.unwrap();
    assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap());
    assert!(!runtime.try_enroll(None).await.unwrap(), "nor without an archive");
    let told = runtime.fixture.outbox.delivery().take_unusable();
    assert_eq!(told.iter().map(|evidence| evidence.problem.reason()).collect::<Vec<_>>(), ["missing-capture"]);
    assert_eq!(open_incidents(&runtime.fixture.outbox).await, [incident]);
}

/// These errors were over at once, so the queue's saved state doesn't keep their incidents. The only diagnosis of the first
/// one is damaged here, and the sample that shows it again is diagnosed without it.
#[tokio::test]
async fn a_damaged_diagnosis_costs_only_the_incident_that_it_ended() {
    let recorded = |numbers: &[u32], minute: u32| {
        let (mut source, records) = mssql_database_errors(numbers, &format!("2025-01-01T12:{minute:02}:00Z"));
        observed_at(&mut source, minute);
        Frame { source, records }
    };
    let archive = Archive::new().await;
    let (mut runtime, first, _) = failed_execution(0, Some(&archive.owner), recorded(&[10_001], 1)).await;
    assert!(open_incidents(&runtime.fixture.outbox).await.is_empty());
    let entries = runtime.fixture.outbox.status(100, None).await.unwrap().entries;
    // The poll that the fixture begins with has a diagnosis of its own.
    let mut diagnoses = entries.into_iter().filter(|entry| match &entry.request.selection {
        CollectionSelection::Diagnostics { parent, .. } => parent.capture == first.capture,
        _ => false,
    });
    let (Some(earlier), None) = (diagnoses.next(), diagnoses.next()) else { panic!("one diagnosis") };
    let delivery = runtime.fixture.outbox.delivery();
    delivery.quarantine_archive(&earlier.capture.observation_id, None).await.unwrap();

    let frame = recorded(&[10_001, 10_002], 5);
    let sample = capture_frame(&mut runtime.fixture.outbox, frame).await;
    assert_eq!(archive.analyze(&mut runtime).await, 1);
    let refusals = delivery.newest_refusals().into_keys().map(|(_, refusal)| refusal).collect::<Vec<_>>();
    assert_eq!(refusals, [culprit_protocol::DiagnosisRefusal::HistoryMissing]);
    let input = runtime.fixture.outbox.diagnostic_input(&sample.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await;
    let parent = input.unwrap().parent;
    let state = runtime.fixture.outbox.diagnostic_input_state(&parent, DIAGNOSTIC_CONTROLLER_VERSION).await;
    assert_ne!(state.unwrap(), crate::collector::outbox::DiagnosticInputState::Pending);
}

/// Neither an archive that doesn't answer nor one that has lost or damaged the sample ends the process. Nobody asks a
/// question whose sample can't be checked.
#[tokio::test]
async fn a_question_waits_for_a_silent_archive_and_is_never_asked_about_a_sample_that_no_longer_matches() {
    for fault in ["silent", "index lost", "rows lost", "rows damaged"] {
        let mut archive = Archive::new().await;
        let mut runtime = failing(&archive, &[1]).await;
        let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
        let archived = archive.take_over(&mut runtime).await;
        let range = archived[&incident.first.capture.observation_id].manifest();
        let rows = range.batches.iter().find(|batch| batch.stream == incident.first.stream).unwrap();
        let (index, rows) = (format!("ranges/{}.json", range.range_id), rows.object.clone());
        // Something that is gone may come back. What is damaged stays so, and isn't read again.
        let (object, reason, again) = match fault {
            "silent" => (&index, None, false),
            "index lost" => (&index, Some("missing-capture"), true),
            _ => (&rows, Some("damaged-capture"), false),
        };
        match fault {
            "silent" => archive.blobs.set_silent(true),
            "rows damaged" => archive.blobs.damage(object),
            _ => archive.blobs.lose(object),
        }
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap(), "{fault}");
        assert_eq!(still_read(&runtime.fixture.outbox).await, 0, "{fault}");
        let reads = archive.blobs.reads_of(object);
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap(), "{fault}");
        assert_eq!(archive.blobs.reads_of(object) > reads, again, "{fault}");
        let told = runtime.fixture.outbox.delivery().take_unusable();
        let told = told.iter().map(|evidence| (evidence.problem.reason(), &evidence.capture)).collect::<Vec<_>>();
        assert_eq!(told, reason.map(|reason| (reason, &incident.first.capture)).into_iter().collect::<Vec<_>>());
        archive.blobs.set_silent(false);
        runtime = archive.restart(runtime).await;
        assert_eq!(open_incidents(&runtime.fixture.outbox).await, std::slice::from_ref(&incident), "{fault}");
        assert_eq!(runtime.try_enroll(Some(&archive.store)).await.unwrap(), fault == "silent", "{fault}");
        if fault == "silent" {
            archive.answer(&mut runtime).await;
            answered_episode(&runtime.fixture.outbox, &incident).await;
        } else {
            assert_eq!(runtime.native_calls(), [0; 5], "{fault}");
            // The next sample is diagnosed, and its own question is asked.
            let sample = next_sample(&archive, &mut runtime, 5).await;
            let open = open_incidents(&runtime.fixture.outbox).await;
            let second = open.iter().find(|incident| incident.first.capture == sample).unwrap();
            assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap(), "{fault}");
            archive.answer(&mut runtime).await;
            answered_episode(&runtime.fixture.outbox, second).await;
            assert_eq!(runtime.native_calls(), [1; 5], "{fault}");
        }
    }
}

/// The archive of another collector has no say here, and a stopped planner leaves nothing behind.
#[tokio::test]
async fn neither_another_archive_nor_a_stopped_process_leaves_a_question_or_a_held_sample() {
    let (mut archive, other) = (Archive::new().await, Archive::new().await);
    let mut runtime = failing(&archive, &[1]).await;
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    archive.take_over(&mut runtime).await;
    assert!(!runtime.try_enroll(Some(&other.store)).await.unwrap());
    assert_eq!(failed_questions(&runtime.fixture.outbox), 1);
    assert_eq!(still_read(&runtime.fixture.outbox).await, 0);

    // The process ends between the read and the end of its step.
    let outbox = &mut runtime.fixture.outbox;
    let stop = CancellationToken::new();
    resolve_evidence(outbox, "saved-source", &incident.first, Some(&archive.store), &stop).await.unwrap().unwrap();
    assert_eq!(still_read(outbox).await, 1);
    let mut runtime = archive.restart(runtime).await;
    assert_eq!(still_read(&runtime.fixture.outbox).await, 1);
    // The question rests after its failure, also in the next process.
    pass(std::time::Duration::from_secs(60)).await;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    assert_eq!(still_read(&runtime.fixture.outbox).await, 0);
    archive.answer(&mut runtime).await;
    answered_episode(&runtime.fixture.outbox, &incident).await;
}

/// The question of one incident of a sample is answered, and that diagnosis is archived while the other incident is being
/// updated.
#[tokio::test]
async fn archiving_an_answered_sibling_while_an_incident_is_updated_does_not_reject_the_update() {
    let archive = Archive::new().await;
    let mut runtime = failing(&archive, &[1, 2]).await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let Outcome::FocusedComplete { result } = runtime.execute(&job).await.outcome else { panic!() };
    runtime.finish(Outcome::FocusedComplete { result }).await;
    let policies = runtime.policies();
    analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap();
    let open = open_incidents(&runtime.fixture.outbox).await;
    let open = open.into_iter().find(DiagnosticEpisode::has_owed_question).unwrap();
    let page = runtime.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 8).await.unwrap();
    let holds = |checkpoint: &&DiagnosticCheckpoint| checkpoint.episodes.iter().any(|episode| episode.id == open.id);
    let sample = page.checkpoints.iter().find(holds).unwrap().input.clone();

    let mut ready = archive.commit_ready(&runtime).await;
    let answered = ready.pop().unwrap();
    let delivery = runtime.fixture.outbox.delivery();
    for earlier in &ready {
        delivery.mark_archived(earlier).await.unwrap();
    }
    // Both wait on one first-in, first-out lock, so the acknowledgement runs as soon as the update releases it.
    let (updated, archived) = tokio::join!(
        crate::collector::diagnostics::leave_unasked(
            &mut runtime.fixture.outbox,
            &sample,
            &open,
            None,
            DiagnosticAnalysisIssue::SourceChanged,
        ),
        delivery.mark_archived(&answered)
    );
    archived.unwrap();
    updated.unwrap();
    let after = open_incidents(&runtime.fixture.outbox).await;
    let after = after.iter().find(|incident| incident.id == open.id).unwrap();
    assert_eq!(after.issue, Some(DiagnosticAnalysisIssue::SourceChanged));
}
