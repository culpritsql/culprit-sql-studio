//! One bounded observation. Source ownership, cancellation and file completion have one controller.
use culprit_model::locate_error;
use culprit_read::cancellation::CollectionCancellation;
mod observation;
mod writer;
use crate::outbox::CaptureLease;
use culprit_admission::SourceGate;
#[cfg(test)]
use culprit_core::telemetry::CollectionRead;
use culprit_core::telemetry::{
    BuiltinCaptureFiles, CollectionDescription, CollectionManifest, CollectionRequest, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, TelemetryRecord, TelemetrySource,
};
use culprit_model::CaptureIdentity;
#[cfg(test)]
use culprit_model::Error;
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;
#[cfg(test)]
use culprit_protocol::CollectionBudget;
#[cfg(test)]
use culprit_protocol::CollectionStatus;
#[cfg(test)]
use culprit_protocol::TelemetryStream;
use culprit_protocol::{CaptureFileAdmission, SourceShutdown};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::Instant;
use writer::ObservationWriter;

pub(crate) use crate::admission::{CaptureStop, SOURCE_SHUTDOWN_TIMEOUT};
pub use crate::admission::{CollectionAdmissionWindow, SOURCE_ADMISSION_START_WINDOW};

pub type CaptureResult = culprit_protocol::CaptureArtifact<CollectionManifest>;

/// Composition supplies the roster that can admit the source of a capture.
pub trait CaptureAdmission: CaptureFileAdmission<CollectionDescription, TelemetryRecord> {}
impl<T: CaptureFileAdmission<CollectionDescription, TelemetryRecord> + ?Sized> CaptureAdmission for T {}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn test_capture_admission() -> Arc<dyn CaptureAdmission> {
    Arc::new(culprit_portable_roster::builtin_roster())
}

#[async_trait::async_trait]
pub trait SourceFactory: Send + Sync {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission>;

    /// Manual captures have no fleet reservation. An admitted factory retains its original absolute bounds.
    fn admission_window(&self) -> Option<CollectionAdmissionWindow> {
        None
    }
    /// Only the admitting controller supplies automatic provenance; a source cannot approve its own dispatch.
    fn investigation_intent(&self) -> Option<&DiagnosticInvestigationIntent> {
        None
    }
    /// Recheck route authority after the durable start transition and before the first native read.
    fn authorize_observation(&self) -> Result<()> {
        Ok(())
    }
    /// Authenticate and configure a lazy source. Native database work belongs to describe/read/verify, where the
    /// controller owns admission and durable cancellation state; opening a factory must not issue database queries.
    async fn open(&self, request: &CollectionRequest) -> Result<Box<dyn TelemetrySource>>;
}

pub async fn collect_once(
    admission: &SourceGate,
    factory: &dyn SourceFactory,
    request: CollectionRequest,
    output: &Path,
    cancellation: &CollectionCancellation,
) -> Result<CollectionManifest> {
    let capture = culprit_admission::observation_identity()?;
    collect(admission, factory, request, output, capture, cancellation, None).await
}

pub async fn collect(
    admission: &SourceGate,
    factory: &dyn SourceFactory,
    request: CollectionRequest,
    output: &Path,
    capture: CaptureIdentity,
    cancellation: &CollectionCancellation,
    lease: Option<&mut CaptureLease<'_>>,
) -> Result<CollectionManifest> {
    collect_diagnosed(admission, factory, request, output, capture, cancellation, lease)
        .await
        .map(|result| result.manifest)
}

pub async fn collect_diagnosed(
    admission: &SourceGate,
    factory: &dyn SourceFactory,
    request: CollectionRequest,
    output: &Path,
    capture: CaptureIdentity,
    cancellation: &CollectionCancellation,
    lease: Option<&mut CaptureLease<'_>>,
) -> Result<CaptureResult> {
    request.validate()?;
    let investigation = factory.investigation_intent().map(DiagnosticInvestigationLineage::from_intent).transpose()?;
    if investigation.as_ref().is_some_and(|lineage| !lineage.matches_request(&request)) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let window = factory.admission_window();
    let binding = lease.as_deref().and_then(CaptureLease::binding_seal);
    let files = ObservationWriter::<BuiltinCaptureFiles>::create(
        factory.capture_admission(),
        output.to_owned(),
        request.clone(),
        capture,
        investigation,
        binding,
    )
    .await?;
    collect_prepared(admission, factory, request, files, cancellation, lease, window).await
}

async fn collect_prepared(
    admission: &SourceGate,
    factory: &dyn SourceFactory,
    request: CollectionRequest,
    files: ObservationWriter<BuiltinCaptureFiles>,
    cancellation: &CollectionCancellation,
    mut lease: Option<&mut CaptureLease<'_>>,
    window: Option<CollectionAdmissionWindow>,
) -> Result<CaptureResult> {
    let relative_deadline = Instant::now() + Duration::from_millis(request.budget.total_timeout_ms.into());
    let deadline = window.map_or(relative_deadline, |window| relative_deadline.min(window.finish_before()));
    let opening_deadline = window.map_or(deadline, |window| deadline.min(window.start_before()));
    let permit = tokio::select! {
        biased;
        _=cancellation.cancelled()=>return files.finish(0, None, Some(CaptureStop::from_error(locate_error!(CollectionStop::Cancelled.error(), "capture.admission.cancelled")))).await,
        _=tokio::time::sleep_until(opening_deadline)=>return files.finish(0, None, Some(CaptureStop::from_error(locate_error!(CollectionStop::TimedOut.error(), "capture.admission.deadline")))).await,
        permit=admission.acquire()=>match permit {
            Ok(permit)=>permit,
            Err(_)=>{
                let error = locate_error!(CollectionStop::CancellationUnconfirmed.error(), "capture.admission.gate_closed");
                files.finish(0, None, Some(CaptureStop::from_error(error.clone()))).await?;
                return Err(error);
            }
        },
    };
    let mut admission = permit;
    let provider = tokio::select! {
        biased;
        _=cancellation.cancelled()=>return files.finish(0, None, Some(CaptureStop::from_error(locate_error!(CollectionStop::Cancelled.error(), "capture.open.cancelled")))).await,
        _=tokio::time::sleep_until(opening_deadline)=>return files.finish(0, None, Some(CaptureStop::from_error(locate_error!(CollectionStop::TimedOut.error(), "capture.open.deadline")))).await,
        provider=factory.open(&request)=>provider,
    };
    let mut source = match provider {
        Ok(source) => source,
        Err(error) => {
            files.finish(0, None, Some(CaptureStop::from_error(error.clone()))).await?;
            return Err(error);
        }
    };
    admission.begin()?;
    let started = match &mut lease {
        Some(lease) => lease.source_started().await,
        None => Ok(()),
    };
    let ready = started
        .and_then(|()| window.map(|window| window.check_start()).transpose())
        .and_then(|_| factory.authorize_observation());
    let result = match ready {
        Err(error) => Err(error),
        Ok(()) => tokio::select! {
            biased;
            _=cancellation.cancelled()=>Err(locate_error!(CollectionStop::Cancelled.error(), "capture.observe.cancelled")),
            _=tokio::time::sleep_until(deadline)=>Err(locate_error!(CollectionStop::TimedOut.error(), "capture.observe.deadline")),
            result=observation::observe(source.as_mut(),&files,&request)=>result,
        },
    };
    let mut shutdown =
        tokio::time::timeout(SOURCE_SHUTDOWN_TIMEOUT, source.close()).await.unwrap_or(SourceShutdown::Unconfirmed);
    let metrics = source.read_metrics();
    if metrics.as_ref().is_some_and(|metrics| metrics.has_unconfirmed_work()) {
        shutdown = SourceShutdown::Unconfirmed;
    }
    admission.settle(shutdown)?;
    if let Some(lease) = &mut lease {
        lease.source_closed(shutdown).await?;
    }
    let queries = source.query_count();
    // Native shutdown precedes waiting for any outstanding storage operation. A slow disk must not delay Attention.
    if shutdown == SourceShutdown::Unconfirmed {
        let error = locate_error!(CollectionStop::CancellationUnconfirmed.error(), "capture.shutdown.unconfirmed");
        return files.finish(queries, metrics, Some(CaptureStop::from_error(error))).await;
    }
    match result {
        Ok(failure) => {
            let manifest = files.finish(queries, metrics, None).await?;
            if let Some(error) = failure { Err(error) } else { Ok(manifest) }
        }
        Err(error) => {
            let manifest = files.finish(queries, metrics, Some(CaptureStop::from_error(error.clone()))).await?;
            if matches!(error.code, culprit_model::ErrorCode::Timeout | culprit_model::ErrorCode::QueryFailed)
                && matches!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(_)))
            {
                Ok(manifest)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests;
