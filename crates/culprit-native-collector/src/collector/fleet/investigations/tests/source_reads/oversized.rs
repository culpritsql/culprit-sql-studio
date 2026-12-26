//! A busy hour of Query Store has more rows than the queue takes back from the archive.

use super::archive::{Archive, has_left, open_incidents};
use super::query_history::{failing_statement, fixture_with, follow_failing_hour};
use super::*;
use crate::capture_fixtures::busy_query_history::busy_query_history;
use crate::collector::delivery::recovery::RecoveryStore as _;
use crate::collector::outbox::Outbox;
use culprit_evidence::delivery::recovery::RecoveryRead as _;
use culprit_protocol::{DiagnosticAnalysisStatus, OutboxLimits, TelemetryStream};

async fn busy_hour(archive: &Archive) -> Runtime {
    let (source, records) = busy_query_history();
    Runtime::from_captured_fixture(fixture_with(Frame { source, records }, Some(&archive.owner)).await).await
}

/// The production failure: this question ended the process, and the next process planned it again.
#[tokio::test]
async fn a_question_about_a_busy_hour_that_left_the_queue_is_answered_once_across_restarts() {
    let mut archive = Archive::new().await;
    let mut runtime = busy_hour(&archive).await;
    let archived = archive.take_over(&mut runtime).await;
    let parent = runtime.fixture.backend.activity.source.clone();
    let range = archived.values().find(|range| range.manifest().source == parent).unwrap();
    let streams = range.manifest().batches.iter().map(|batch| batch.stream).collect::<Vec<_>>();
    assert_eq!(streams.len(), 4, "{streams:?}");
    assert!(has_left(&runtime, &range.manifest().capture.observation_id).await);
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();

    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
    // The queue holds the row of the question, and not the hour that it comes from.
    let (_, row) = runtime.fixture.outbox.diagnostic_evidence(&incident.first).await.unwrap();
    assert_eq!(row.record.stream(), TelemetryStream::QueryRuntime);
    assert!(runtime.fixture.outbox.status(1, None).await.unwrap().charged_bytes < 512 * 1024);
    for _ in 0..2 {
        runtime = archive.restart(runtime).await;
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap(), "the question is already queued");
    }
    archive.answer(&mut runtime).await;
    let answered = failing_statement(&runtime.fixture.outbox).await;
    assert_eq!(answered.id, incident.id);
    assert_eq!(answered.analysis, DiagnosticAnalysisStatus::Recorded);
    assert_eq!(answered.first, incident.first);
    assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap());
    assert_eq!(runtime.native_calls(), [1; 5]);
    archive.take_over(&mut runtime).await;
    assert!(runtime.fixture.outbox.status(1, None).await.unwrap().charged_bytes < 512 * 1024);
}

/// A machine that lost its queue has the hour only in the archive, and still owes its diagnosis.
#[tokio::test]
async fn a_busy_hour_that_only_the_archive_still_has_gets_the_same_diagnosis() {
    use crate::collector::delivery::diagnostic_recovery::load_diagnostic_input;
    let archive = Archive::new().await;
    let runtime = busy_hour(&archive).await;
    let before = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    let range = archive.commit(&runtime, &before.first.capture.observation_id).await;

    let directory = tempfile::tempdir().unwrap();
    let admission = crate::collector::capture::test_capture_admission();
    let path = directory.path().join("outbox");
    let mut cold = Outbox::create_remote(admission, &path, OutboxLimits::default(), archive.store.id()).unwrap();
    cold.recover().await.unwrap();
    let input = load_diagnostic_input(&archive.store, &range.manifest().range_id).await.unwrap();
    cold.restore_diagnostic_input("saved-source", input, &archive.store).await.unwrap();
    let sequence = archive.store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
    cold.begin_diagnostic_epoch(&archive.owner, sequence).await.unwrap();
    let (policies, stop) = (runtime.policies(), CancellationToken::new());
    assert_eq!(analyze_pending(&mut cold, &policies, &stop, 10, Some(&archive.store)).await.unwrap(), 1);
    assert_eq!(analyze_pending(&mut cold, &policies, &stop, 10, Some(&archive.store)).await.unwrap(), 0);
    let sample = &before.first.capture.observation_id;
    follow_failing_hour(&mut cold, &runtime.fixture.inventory, sample, &runtime.fixture.backend.activity).await;
    let after = failing_statement(&cold).await;
    assert_eq!((&after.id, &after.signal, &after.first), (&before.id, &before.signal, &before.first));
}

/// Reading it again at every poll would cost megabytes each time, for the same answer.
#[tokio::test]
async fn a_sample_that_never_fits_is_told_once_and_not_read_again_by_this_process() {
    use crate::collector::delivery::recovery::{EvidenceProblem, too_large};
    use crate::collector::outbox::EvidenceRead;
    let mut archive = Archive::new().await;
    let mut runtime = busy_hour(&archive).await;
    let archived = archive.take_over(&mut runtime).await;
    let incident = open_incidents(&runtime.fixture.outbox).await.pop().unwrap();
    let range = archived[&incident.first.capture.observation_id].manifest();
    let index = format!("ranges/{}.json", range.range_id);
    let read = EvidenceRead {
        operation: "read-evidence",
        connection: "saved-source",
        capture: &incident.first.capture,
        row: Some(&incident.first),
    };
    runtime.fixture.outbox.unusable(read, &too_large(10_200_000, 4_194_304));
    let reads = archive.blobs.reads_of(&index);
    for _ in 0..2 {
        assert!(!runtime.try_enroll(Some(&archive.store)).await.unwrap());
    }
    assert_eq!(archive.blobs.reads_of(&index), reads);
    let told = runtime.fixture.outbox.delivery().take_unusable();
    assert_eq!(told.iter().map(|evidence| evidence.problem).collect::<Vec<_>>(), [EvidenceProblem::OversizedItem]);
    // This one does fit, and a new process looks for itself.
    runtime = archive.restart(runtime).await;
    assert!(runtime.try_enroll(Some(&archive.store)).await.unwrap());
}
