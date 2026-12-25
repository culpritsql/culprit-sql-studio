//! Blocking artifact I/O has one owner and cannot occupy the runtime that cancels native source work.
use super::CaptureStop;
use crate::collection_files::CaptureFiles;
use culprit_model::CaptureIdentity;
use culprit_model::Result;
use culprit_model::error::StoppedRead;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_protocol::{
    CaptureArtifact, CaptureFileAdmission, CaptureFileManifest, collector_outbox::CaptureReadDomain,
};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

type CaptureWriter<D> = CaptureFiles<D, <D as CaptureReadDomain>::References>;

pub struct ObservationWriter<D: CaptureReadDomain> {
    files: Arc<Mutex<Option<CaptureWriter<D>>>>,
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
        binding: Option<crate::capture_binding::SavedBindingSeal>,
    ) -> Result<Self> {
        let language = culprit_model::i18n::LanguageContext::current();
        let files = culprit_admission::disk::run(move || {
            language.run(|| CaptureFiles::create_in(admission, &directory, request, capture, investigation, binding))
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))??;
        Ok(Self { files: Arc::new(Mutex::new(Some(files))) })
    }
    pub async fn apply<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut CaptureWriter<D>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        // Take ownership before dispatch. Cancelling the caller cannot reorder a pending write after finalization.
        let mut files = self.files.clone().lock_owned().await;
        let language = culprit_model::i18n::LanguageContext::current();
        culprit_admission::disk::run(move || {
            language.run(move || {
                operation(files.as_mut().ok_or_else(|| locate_error!(CollectionStop::StorageFailed.error()))?)
            })
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))?
    }
    pub async fn finish(
        &self,
        queries: u32,
        metrics: Option<D::ReadMetrics>,
        stop: Option<CaptureStop>,
        stopped: Option<StoppedRead>,
    ) -> Result<CaptureArtifact<CaptureFileManifest<D>>> {
        let mut files = self.files.clone().lock_owned().await;
        let language = culprit_model::i18n::LanguageContext::current();
        culprit_admission::disk::run(move || {
            language.run(move || {
                let mut files = files.take().ok_or_else(|| locate_error!(CollectionStop::StorageFailed.error()))?;
                files.manifest.read_metrics = metrics;
                files.manifest.stopped_read = stopped;
                if let Some(stop) = stop {
                    files.invalidate(stop.reason, stop.diagnostic());
                }
                let finished = files.finish_diagnosed(queries);
                culprit_admission::disk::written();
                finished
            })
        })
        .await
        .map_err(|_| locate_error!(CollectionStop::StorageFailed.error()))?
    }
}
