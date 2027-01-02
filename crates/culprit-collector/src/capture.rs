//! One bounded observation. Source ownership, cancellation and file completion have one controller.
use culprit_model::locate_error;
use tokio_util::sync::CancellationToken;
mod observation;
#[doc(hidden)]
pub mod writer;
use culprit_admission::{SourceGate, SourcePermit};
use culprit_model::{
    CaptureIdentity, Error, Result,
    error::{StoppedRead, TimeLimit},
    error_detail::CollectionStop,
};
use culprit_protocol::{
    CaptureArtifact, CaptureFileAdmission, CaptureFileManifest, CaptureSource, SourceShutdown,
    collector_outbox::CaptureReadDomain, lost_read::SessionJournal,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::time::Instant;
use writer::ObservationWriter;

pub use crate::admission::{
    Admits, CollectionAdmissionWindow, ReadAdmission, ReadStage, SOURCE_ADMISSION_START_WINDOW, time_is_over,
};
#[doc(hidden)]
pub use crate::admission::{CaptureStop, SOURCE_SETTLEMENT_TIMEOUT, SOURCE_SHUTDOWN_TIMEOUT};

pub type CaptureResult<D> = CaptureArtifact<CaptureFileManifest<D>>;

/// Composition supplies the roster that can admit the source of a capture.
pub trait CaptureAdmission<D: CaptureReadDomain>: CaptureFileAdmission<D::Description, D::Row> {}
impl<D: CaptureReadDomain, T: CaptureFileAdmission<D::Description, D::Row> + ?Sized> CaptureAdmission<D> for T {}

/// A durable authority records native start and shutdown before publication.
#[async_trait::async_trait]
pub trait CaptureReservation: Send {
    fn binding_seal(&self) -> Option<crate::capture_binding::SavedBindingSeal>;
    async fn source_started(&mut self) -> Result<()>;
    async fn source_closed(&mut self, shutdown: SourceShutdown) -> Result<()>;
}

#[async_trait::async_trait]
pub trait SourceFactory<D: CaptureReadDomain>: Send + Sync {
    fn capture_admission(&self) -> Arc<dyn CaptureAdmission<D>>;

    /// The admission of a read that a fleet asked for. Manual captures have none.
    fn admission(&self) -> Option<&ReadAdmission<'_>> {
        None
    }
    /// Writes down that the source may be at work from now on, if somebody keeps such a record. The read adds its
    /// sessions to it.
    async fn record_start(&self) -> Result<Option<Arc<dyn SessionJournal>>> {
        Ok(None)
    }
    /// Only the admitting controller supplies automatic provenance; a source cannot approve its own dispatch.
    fn investigation_intent(&self) -> Option<&D::Intent> {
        None
    }
    /// Recheck route authority after the durable start transition and before the first native read.
    fn authorize_observation(&self) -> Result<()> {
        Ok(())
    }
    /// Authenticate and configure a lazy source. Native database work belongs to describe/read/verify, where the
    /// controller owns admission and durable cancellation state; opening a factory must not issue database queries.
    async fn open(&self, request: &D::Request) -> Result<Box<dyn CaptureSource<D>>>;
}

pub async fn collect_once<D: CaptureReadDomain>(
    admission: &SourceGate,
    factory: &dyn SourceFactory<D>,
    request: D::Request,
    output: &Path,
    cancellation: &CancellationToken,
) -> Result<CaptureFileManifest<D>> {
    let capture = culprit_admission::observation_identity()?;
    collect(admission, factory, request, output, capture, cancellation, None).await
}

pub async fn collect<D: CaptureReadDomain>(
    admission: &SourceGate,
    factory: &dyn SourceFactory<D>,
    request: D::Request,
    output: &Path,
    capture: CaptureIdentity,
    cancellation: &CancellationToken,
    lease: Option<&mut dyn CaptureReservation>,
) -> Result<CaptureFileManifest<D>> {
    collect_diagnosed(admission, factory, request, output, capture, cancellation, lease)
        .await
        .map(|result| result.manifest)
}

pub async fn collect_diagnosed<D: CaptureReadDomain>(
    admission: &SourceGate,
    factory: &dyn SourceFactory<D>,
    request: D::Request,
    output: &Path,
    capture: CaptureIdentity,
    cancellation: &CancellationToken,
    lease: Option<&mut dyn CaptureReservation>,
) -> Result<CaptureResult<D>> {
    D::validate_request(&request)?;
    let investigation = factory.investigation_intent().map(|intent| D::investigation(intent, &request)).transpose()?;
    let binding = lease.as_deref().and_then(|lease| lease.binding_seal());
    let files = ObservationWriter::<D>::create(
        factory.capture_admission(),
        output.to_owned(),
        request.clone(),
        capture,
        investigation,
        binding,
    )
    .await?;
    collect_prepared(admission, factory, request, files, cancellation, lease).await
}

/// Why the source of a capture wasn't opened.
struct NotStarted {
    error: Error,
    /// The collector itself ended it. Its manifest says why, so the capture as such worked.
    is_stop: bool,
}
impl From<Error> for NotStarted {
    fn from(error: Error) -> Self {
        Self { error, is_stop: false }
    }
}
fn stopped(error: Error) -> NotStarted {
    NotStarted { error, is_stop: true }
}
/// A source that is open, and how long the read may still take. Writes to the collector's own disk don't count.
struct Opened<D: CaptureReadDomain> {
    permit: SourcePermit,
    source: Box<dyn CaptureSource<D>>,
    time_left: Duration,
    record: Option<Arc<dyn SessionJournal>>,
}

/// Everything on the collector's side is ready. Only what is left between the admission and the source happens here.
async fn open<D: CaptureReadDomain>(
    gate: &SourceGate,
    factory: &dyn SourceFactory<D>,
    request: &D::Request,
    cancellation: &CancellationToken,
) -> Result<Opened<D>, NotStarted> {
    let cancelled = || stopped(locate_error!(CollectionStop::Cancelled.error(), "capture.admission.cancelled"));
    if cancellation.is_cancelled() {
        return Err(cancelled());
    }
    let budget = D::budget(request);
    let admission = factory.admission();
    if let Some(admission) = admission {
        admission.admit(budget).await?;
    }
    let mut time_left = Duration::from_millis(budget.total_timeout_ms.into());
    let opens_until = |time_left| match admission {
        Some(admission) => {
            let window = admission.window()?;
            Ok(((Instant::now() + time_left).min(window.start_before()), CollectionStop::AdmissionExpired))
        }
        None => Ok::<_, Error>((Instant::now() + time_left, CollectionStop::TimedOut)),
    };
    let (asked_at, (until, too_late)) = (Instant::now(), opens_until(time_left)?);
    let permit = tokio::select! {
        biased;
        _=cancellation.cancelled()=>return Err(cancelled()),
        _=tokio::time::sleep_until(until)=>return Err(stopped(locate_error!(too_late.error(), "capture.admission.deadline"))),
        permit=gate.acquire()=>permit.map_err(|_| locate_error!(CollectionStop::CancellationUnconfirmed.error(), "capture.admission.gate_closed"))?,
    };
    time_left = time_left.saturating_sub(asked_at.elapsed());
    let record = factory.record_start().await?;
    if let Some(admission) = admission {
        admission.renew(budget)?;
    }
    let (asked_at, (until, too_late)) = (Instant::now(), opens_until(time_left)?);
    let source = tokio::select! {
        biased;
        _=cancellation.cancelled()=>return Err(stopped(locate_error!(CollectionStop::Cancelled.error(), "capture.open.cancelled"))),
        _=tokio::time::sleep_until(until)=>return Err(stopped(locate_error!(too_late.error(), "capture.open.deadline"))),
        source=factory.open(request)=>source?,
    };
    Ok(Opened { permit, source, time_left: time_left.saturating_sub(asked_at.elapsed()), record })
}

#[doc(hidden)]
pub async fn collect_prepared<D: CaptureReadDomain>(
    admission: &SourceGate,
    factory: &dyn SourceFactory<D>,
    request: D::Request,
    files: ObservationWriter<D>,
    cancellation: &CancellationToken,
    mut lease: Option<&mut dyn CaptureReservation>,
) -> Result<CaptureResult<D>> {
    let opened = open(admission, factory, &request, cancellation).await;
    let Opened { permit: mut admission, mut source, time_left, record } = match opened {
        Ok(opened) => opened,
        Err(NotStarted { error, is_stop }) => {
            let stopped = files.finish(0, None, Some(CaptureStop::from_error(error.clone())), None).await?;
            return if is_stop { Ok(stopped) } else { Err(error) };
        }
    };
    admission.begin()?;
    let started = match &mut lease {
        Some(lease) => lease.source_started().await,
        None => Ok(()),
    };
    // That was the last write before the first statement.
    let window =
        started.and_then(|()| factory.admission().map(|admission| admission.renew(D::budget(&request))).transpose());
    let mut deadline = Instant::now() + time_left;
    if let Ok(Some(window)) = &window {
        deadline = deadline.min(window.finish_before());
    }
    let ready = window
        .and_then(|window| window.map(|window| window.check_start()).transpose())
        .and_then(|_| factory.authorize_observation());
    let mut out_of_time = false;
    let mut place = observation::Place::default();
    let reached = |stage| factory.admission().into_iter().for_each(|admission| admission.reached(stage));
    if ready.is_ok() {
        reached(ReadStage::Dispatched);
    }
    let result = match ready {
        Err(error) => Err(error),
        Ok(()) => tokio::select! {
            biased;
            _=cancellation.cancelled()=>Err(locate_error!(CollectionStop::Cancelled.error(), "capture.observe.cancelled")),
            _=time_is_over(deadline, record.as_deref())=>{
                out_of_time = true;
                Err(locate_error!(CollectionStop::TimedOut.error(), "capture.observe.deadline"))
            },
            result=observation::observe(source.as_mut(),&files,&request,&mut place)=>result,
        },
    };
    let collector_stops = async {
        cancellation.cancelled().await;
        tokio::time::sleep(SOURCE_SHUTDOWN_TIMEOUT).await;
    };
    let mut shutdown = tokio::select! {
        biased;
        shutdown=source.close()=>shutdown,
        _=tokio::time::sleep(SOURCE_SETTLEMENT_TIMEOUT)=>SourceShutdown::Unconfirmed,
        _=collector_stops=>SourceShutdown::Unconfirmed,
    };
    reached(ReadStage::Ended);
    let metrics = source.read_metrics();
    if metrics.as_ref().is_some_and(D::has_unconfirmed_work) {
        shutdown = SourceShutdown::Unconfirmed;
    }
    admission.settle(shutdown)?;
    if let Some(lease) = &mut lease {
        lease.source_closed(shutdown).await?;
    }
    let queries = source.query_count();
    // The source knows its statement, the collector what it had asked for, and the error which answer was no use.
    let first = result.as_ref().map_or_else(Some, Option::as_ref);
    let refused = first.and_then(Error::refused_answer).cloned();
    let mut stopped = place
        .complete(source.stopped_read())
        .or_else(|| out_of_time.then(|| StoppedRead::at_limit(TimeLimit::Capture)))
        .or_else(|| refused.is_some().then(StoppedRead::ended));
    if let Some(read) = &mut stopped {
        read.interval = D::interval(&request);
        read.refused = refused;
        // The read's own end came after this one, so it can't say why.
        read.limit = if out_of_time { Some(TimeLimit::Capture) } else { read.limit };
        read.stop_confirmed = shutdown != SourceShutdown::Unconfirmed;
    }
    // Native shutdown precedes waiting for any outstanding storage operation. A slow disk must not delay Attention.
    if shutdown == SourceShutdown::Unconfirmed {
        let error = CollectionStop::CancellationUnconfirmed.error();
        let error = match first {
            Some(first) => error.with_diagnostic_from(first),
            None => locate_error!(error, "capture.shutdown.unconfirmed"),
        };
        return files.finish(queries, metrics, Some(CaptureStop::from_error(error)), stopped).await;
    }
    match result {
        Ok(failure) => {
            let manifest = files.finish(queries, metrics, None, stopped.clone()).await?;
            if let Some(error) = failure { Err(error.with_stopped_read(stopped)) } else { Ok(manifest) }
        }
        Err(error) => {
            let stop = CaptureStop::from_error(error.clone());
            let manifest = files.finish(queries, metrics, Some(stop), stopped.clone()).await?;
            if matches!(error.code, culprit_model::ErrorCode::Timeout | culprit_model::ErrorCode::QueryFailed)
                && matches!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(_)))
            {
                Ok(manifest)
            } else {
                Err(error.with_stopped_read(stopped))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod scripted;
#[cfg(test)]
mod tests;
