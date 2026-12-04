//! One bounded observation. Source ownership, cancellation and file completion have one controller.
use culprit_model::locate_error;
use culprit_read::cancellation::CollectionCancellation;
mod writer;
use crate::outbox::CaptureLease;
use culprit_admission::SourceGate;
use culprit_core::telemetry::{
    CollectionDescription, CollectionManifest, CollectionRead, CollectionRequest, DiagnosticInvestigationIntent,
    DiagnosticInvestigationLineage, TelemetryRecord, TelemetrySource,
};
use culprit_model::CaptureIdentity;
use culprit_model::error_detail::CollectionStop;
use culprit_model::{Error, Result, error::ErrorDiagnostic};
use culprit_protocol::CollectionStatus;
use culprit_protocol::{CollectionBudget, SourceShutdown, TelemetryStream};
use std::{collections::HashSet, path::Path, sync::Arc, time::Duration};
use tokio::time::Instant;
use writer::ObservationWriter;

pub(crate) const SOURCE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
pub const SOURCE_ADMISSION_START_WINDOW: Duration = Duration::from_secs(5);

/// A sealed artifact and its live diagnostic. Only the manifest goes to disk.
#[derive(Debug)]
pub struct CaptureResult {
    pub manifest: CollectionManifest,
    pub diagnostic: Option<Box<ErrorDiagnostic>>,
}

#[derive(Debug)]
pub(crate) struct CaptureStop {
    pub reason: CollectionStop,
    error: Box<Error>,
}

impl CaptureStop {
    pub fn from_error(error: Error) -> Self {
        Self::with_reason(CollectionStop::from_error(&error), error)
    }

    pub fn with_reason(reason: CollectionStop, error: Error) -> Self {
        let error = if error.diagnostic().and_then(ErrorDiagnostic::locator).is_some() {
            error
        } else {
            locate_error!(error, "capture.stream.source_error")
        };
        Self { reason, error: Box::new(error) }
    }

    pub fn diagnostic(&self) -> Option<&ErrorDiagnostic> {
        self.error.diagnostic()
    }

    pub fn into_error(self) -> Error {
        self.reason.error().with_diagnostic_from(&self.error)
    }
}

/// An already persisted fleet reservation. Slow storage/authentication cannot move its native work window.
#[derive(Clone, Copy, Debug)]
pub struct CollectionAdmissionWindow {
    start_before: Instant,
    finish_before: Instant,
    settle_before: Instant,
}
impl CollectionAdmissionWindow {
    pub fn new(admitted_at: Instant, budget: &CollectionBudget) -> Result<Self> {
        budget.validate()?;
        let start_before = admitted_at
            .checked_add(SOURCE_ADMISSION_START_WINDOW)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let finish_before = start_before
            .checked_add(Duration::from_millis(budget.total_timeout_ms.into()))
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        let settle_before = finish_before
            .checked_add(SOURCE_SHUTDOWN_TIMEOUT)
            .ok_or_else(|| locate_error!(CollectionStop::TimedOut.error()))?;
        Ok(Self { start_before, finish_before, settle_before })
    }
    pub fn check_start(&self) -> Result<()> {
        if Instant::now() >= self.start_before {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok(())
    }
    pub fn start_before(&self) -> Instant {
        self.start_before
    }
    pub fn finish_before(&self) -> Instant {
        self.finish_before
    }
    pub fn settle_before(&self) -> Instant {
        self.settle_before
    }
}

/// Composition supplies the roster that can admit the source of a capture.
pub trait CaptureAdmission: Send + Sync {
    fn require(&self, id: &culprit_model::EngineId) -> Result<culprit_model::Engine>;

    fn check_description(&self, _source: &CollectionDescription) -> Result<()> {
        Ok(())
    }

    fn check_record(&self, _source: &CollectionDescription, _record: &TelemetryRecord) -> Result<()> {
        Ok(())
    }
}

impl CaptureAdmission for culprit_model::Roster {
    fn require(&self, id: &culprit_model::EngineId) -> Result<culprit_model::Engine> {
        Self::require(self, id)
    }
}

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
    let files = ObservationWriter::create(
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
    files: ObservationWriter,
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
            result=observe(source.as_mut(),&files,&request)=>result,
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

async fn observe(
    source: &mut dyn TelemetrySource,
    files: &ObservationWriter,
    request: &CollectionRequest,
) -> Result<Option<Error>> {
    let description = source.describe().await?;
    files.apply(move |files| files.describe(description)).await?;
    let mut failure = None;
    for (index, stream) in request.collection().source_streams().iter().copied().enumerate() {
        match collect_stream(source, files, index, stream).await {
            Ok(Some(stop)) => {
                files
                    .apply(move |files| {
                        files.stop(index, stop.reason, stop.diagnostic());
                        Ok(())
                    })
                    .await?
            }
            Ok(None) => files.apply(move |files| files.seal(index)).await?,
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::StorageFailed => return Err(error),
            Err(error) => {
                let recorded = error.clone();
                files
                    .apply(move |files| {
                        files.fail_stream(index, &recorded);
                        Ok(())
                    })
                    .await?;
                failure.get_or_insert(error);
            }
        }
    }
    let complete = files
        .apply(|files| {
            Ok(files.manifest.request.collection().source_streams().iter().all(|stream| {
                files
                    .manifest
                    .files
                    .iter()
                    .any(|file| file.stream == *stream && file.status == CollectionStatus::Complete)
            }))
        })
        .await?;
    if complete {
        let completion = source.finish().await?;
        if completion.is_verified() {
            files
                .apply(move |files| {
                    files.confirm_source(completion)?;
                    Ok(())
                })
                .await?;
        } else {
            files
                .apply(|files| {
                    let error =
                        locate_error!(CollectionStop::SourceChanged.error(), "capture.source.completion_verified");
                    files.invalidate(CollectionStop::SourceChanged, error.diagnostic());
                    Ok(())
                })
                .await?;
        }
    }
    Ok(failure)
}

async fn collect_stream(
    source: &mut dyn TelemetrySource,
    files: &ObservationWriter,
    index: usize,
    stream: TelemetryStream,
) -> Result<Option<CaptureStop>> {
    let mut cursor: Option<String> = None;
    let mut visited = HashSet::new();
    loop {
        if let Err(reason) = files.apply(move |files| Ok(files.begin_page(index))).await? {
            return Ok(Some(reason));
        }
        match source.read_page(stream, cursor.as_deref()).await? {
            CollectionRead::Stopped(reason) => {
                return Ok(Some(CaptureStop::with_reason(
                    reason,
                    locate_error!(reason.error(), "capture.stream.source_stopped"),
                )));
            }
            CollectionRead::Page { records, next_cursor } => {
                if let Some(reason) = files.apply(move |files| files.write_page(index, &records)).await? {
                    return Ok(Some(reason));
                }
                let Some(next) = next_cursor else {
                    return Ok(None);
                };
                let invalid = CollectionStop::InvalidPage;
                let error = if next.is_empty() {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_present"))
                } else if next.len() > culprit_protocol::MAX_CURSOR_BYTES {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_bounded"))
                } else if !visited.insert(next.clone()) {
                    Some(locate_error!(invalid.error(), "capture.stream.cursor_advances"))
                } else {
                    None
                };
                if let Some(error) = error {
                    return Ok(Some(CaptureStop::with_reason(invalid, error)));
                }
                cursor = Some(next);
            }
        }
    }
}

#[cfg(test)]
mod tests;
