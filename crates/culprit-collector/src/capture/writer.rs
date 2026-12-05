//! Blocking artifact I/O has one owner and cannot occupy the runtime that cancels native source work.
use super::CaptureStop;
use crate::collection_files::CaptureFiles;
use culprit_model::CaptureIdentity;
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_protocol::{
    CaptureArtifact, CaptureFileAdmission, CaptureFileManifest, collector_outbox::CaptureReadDomain,
};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

pub(super) struct ObservationWriter<D: CaptureReadDomain> {
    files: Arc<Mutex<Option<CaptureFiles<D, D::References>>>>,
}
impl<D: CaptureReadDomain> Clone for ObservationWriter<D> {
    fn clone(&self) -> Self {
        Self { files: self.files.clone() }
    }
}
impl<D: CaptureReadDomain> ObservationWriter<D> {
    pub async fn create(
        admission: Arc<dyn CaptureFileAdmission<D::Description, D::Row>>,
        directory: PathBuf,
        request: D::Request,
        capture: CaptureIdentity,
        investigation: Option<D::Investigation>,
        binding: Option<crate::outbox::saved_binding::SavedBindingSeal>,
    ) -> Result<Self> {
        let files = tokio::task::spawn_blocking(move || {
            CaptureFiles::create_in(admission, &directory, request, capture, investigation, binding)
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))??;
        Ok(Self { files: Arc::new(Mutex::new(Some(files))) })
    }
    pub async fn apply<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut CaptureFiles<D, D::References>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // Take ownership before dispatch. Cancelling the caller cannot reorder a pending write after finalization.
        let mut files = self.files.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            operation(files.as_mut().ok_or_else(|| locate_error!(CollectionStop::StorageFailed.error()))?)
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))?
    }
    pub async fn finish(
        &self,
        queries: u32,
        metrics: Option<D::ReadMetrics>,
        stop: Option<CaptureStop>,
    ) -> Result<CaptureArtifact<CaptureFileManifest<D>>> {
        let mut files = self.files.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let mut files = files.take().ok_or_else(|| locate_error!(CollectionStop::StorageFailed.error()))?;
            files.manifest.read_metrics = metrics;
            if let Some(stop) = stop {
                files.invalidate(stop.reason, stop.diagnostic());
            }
            files.finish_diagnosed(queries)
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionRequest, CollectionSelection};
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
            crate::capture::test_capture_admission(),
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
}
