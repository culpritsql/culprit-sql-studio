use culprit_collector::capture::{CaptureStop, writer::ObservationWriter};
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRequest, CollectionSelection};
use culprit_model::{error_detail::CollectionStop, locate_error};
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionStatus;

#[tokio::test(flavor = "current_thread")]
async fn stalled_storage_keeps_cancellation_timers_live_and_cannot_write_after_finalization() {
    let directory = tempfile::tempdir().unwrap();
    let request = CollectionRequest {
        subject: culprit_core::telemetry::CollectionSubject::Database,
        selection: CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    };
    let writer = ObservationWriter::<BuiltinCaptureFiles>::create(
        crate::collector::capture::test_capture_admission(),
        directory.path().join("capture"),
        request,
        culprit_admission::observation_identity().unwrap(),
        None,
        None,
    )
    .await
    .unwrap();
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, blocked) = std::sync::mpsc::channel();
    let pending = writer.clone();
    let writing = tokio::spawn(async move {
        pending
            .apply(move |files| {
                let _ = entered.send(());
                let _ = blocked.recv();
                files.manifest.source_queries = 17;
                Ok(())
            })
            .await
    });
    waiting.await.unwrap();
    writing.abort();
    assert!(writing.await.unwrap_err().is_cancelled());
    let stop = CaptureStop::from_error(locate_error!(CollectionStop::Cancelled.error()));
    let finishing = writer.finish(23, None, Some(stop));
    tokio::pin!(finishing);
    // A blocked filesystem operation must not stall this current-thread runtime or let finish overtake it.
    assert!(tokio::time::timeout(std::time::Duration::from_millis(20), &mut finishing).await.is_err());
    release.send(()).unwrap();
    let result = finishing.await.unwrap().manifest;
    assert_eq!(result.source_queries, 23);
    assert_eq!(result.status, CollectionStatus::Incomplete(CollectionStop::Cancelled));
    assert!(writer.apply(|_| Ok(())).await.is_err());
}
