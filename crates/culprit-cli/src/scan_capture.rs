//! Explicit local originals enter the existing scan owner; ordinary scans never open an Outbox.
use clap::Args;
use culprit_collector_host::outbox::CompletedCaptureBudget;
use culprit_core::{
    Report, Result,
    limits::OperationGuard,
    telemetry::{CollectionStop, DeliveryProblem},
};
use culprit_read::cancellation::CollectionCancellation;
use culprit_workspace::{
    LocalCaptureAnalysisKind, LocalCaptureById, LocalCaptureByIdRequest, LocalCaptureIdReader, LocalCaptureScan,
    OutboxLocalCaptureReader, Workspace,
};
use std::{future::Future, path::PathBuf, pin::Pin};

type ScanTask<'a> = Pin<Box<dyn Future<Output = Result<culprit_core::ProviderCall<Box<Report>>>> + 'a>>;

#[derive(Args, Default)]
#[command(group(clap::ArgGroup::new("captured_original").multiple(false)))]
pub(crate) struct CapturedScanArgs {
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_core::t!("view.source_overhead.intake"))]
    source_overhead_capture: Option<String>,
    #[arg(long, value_name = "DIRECTORY", requires = "captured_original", help = culprit_core::t!("view.hyperscale_log_components.intake.outbox"))]
    evidence_outbox: Option<PathBuf>,
    #[command(flatten)]
    mssql: mssql::CapturedArgs,
}

#[derive(Clone, Copy)]
struct CapturedOriginal<'a> {
    observation_id: &'a str,
    analysis: LocalCaptureAnalysisKind,
}
impl CapturedScanArgs {
    fn original(&self) -> Result<Option<CapturedOriginal<'_>>> {
        let source_overhead = self.source_overhead_capture.as_deref().map(|observation_id| CapturedOriginal {
            observation_id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
        });
        let mut selected = source_overhead.into_iter().chain(self.mssql.selections());
        let original = selected.next();
        if selected.next().is_some() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(original)
    }
}

pub(crate) fn scan<'a>(
    workspace: &'a Workspace,
    args: &'a crate::ScanArgs,
    observation: culprit_core::ProviderOperationObservation,
) -> ScanTask<'a> {
    Box::pin(scan_body(workspace, args, observation))
}
async fn scan_body(
    workspace: &Workspace,
    args: &crate::ScanArgs,
    observation: culprit_core::ProviderOperationObservation,
) -> Result<culprit_core::ProviderCall<Box<Report>>> {
    let options = args.snapshot_options();
    match (&args.captured.evidence_outbox, args.captured.original()?) {
        (None, None) => {
            boxed_report(workspace.scan_with_log(&args.connection, &options, args.query_log.as_deref(), observation))
                .await
        }
        (Some(directory), Some(original)) => {
            let reader = OutboxLocalCaptureReader::directory(
                directory.clone(),
                CompletedCaptureBudget::default(),
                workspace.shared_roster(),
            )?;
            let cancellation = CollectionCancellation::default();
            let action = captured_scan(workspace, args, &reader, original, &cancellation, observation);
            crate::collection_shutdown::run(&cancellation, action).await
        }
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

fn captured_scan<'a>(
    workspace: &'a Workspace,
    args: &'a crate::ScanArgs,
    reader: &'a dyn LocalCaptureIdReader,
    original: CapturedOriginal<'a>,
    cancellation: &'a CollectionCancellation,
    observation: culprit_core::ProviderOperationObservation,
) -> ScanTask<'a> {
    Box::pin(captured_scan_body(workspace, args, reader, original, cancellation, observation))
}
async fn captured_scan_body(
    workspace: &Workspace,
    args: &crate::ScanArgs,
    reader: &dyn LocalCaptureIdReader,
    original: CapturedOriginal<'_>,
    cancellation: &CollectionCancellation,
    observation: culprit_core::ProviderOperationObservation,
) -> Result<culprit_core::ProviderCall<Box<Report>>> {
    let route = workspace.capture_local_scan(&args.connection)?;
    let captured = read(&route, reader, original, cancellation).await?;
    let options = args.snapshot_options();
    scan_until_cancelled(cancellation, || route.attach(&options, args.query_log.as_deref(), captured, observation))
        .await
}

/// The selected public scan may return a large Report; only this adapter transports it into CLI ownership.
fn boxed_report<'a>(work: impl Future<Output = Result<culprit_core::ProviderCall<Box<Report>>>> + 'a) -> ScanTask<'a> {
    Box::pin(work)
}

async fn scan_until_cancelled<T, F>(cancellation: &CollectionCancellation, start: impl FnOnce() -> F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    ensure_not_cancelled(cancellation)?;
    let scanning = start();
    tokio::pin!(scanning);
    let report = tokio::select! {
        biased;
        _ = cancellation.cancelled() => {
            // The normal scan API has no cancel-and-await settlement. Retire this same future so its
            // native guard retains any unresolved debt; never claim confirmed native shutdown.
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        result = &mut scanning => result,
    }?;
    ensure_not_cancelled(cancellation)?;
    Ok(report)
}

fn ensure_not_cancelled(cancellation: &CollectionCancellation) -> Result<()> {
    if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
}

async fn read(
    route: &LocalCaptureScan<'_>,
    reader: &dyn LocalCaptureIdReader,
    original: CapturedOriginal<'_>,
    cancellation: &CollectionCancellation,
) -> Result<LocalCaptureById> {
    let guard = OperationGuard::new(reader.timeout())?;
    let reading = reader.analyze(LocalCaptureByIdRequest {
        connection: route.label(),
        connection_id: route.saved_id(),
        observation_id: original.observation_id,
        analysis: original.analysis,
        operation: guard.handle(),
    });
    tokio::pin!(reading);
    let result = tokio::select! {
        biased;
        _ = cancellation.cancelled() => {
            drop(guard);
            // Retain the original local read until its started worker releases ownership.
            reading.await
        }
        result = &mut reading => result,
    }?;
    ensure_not_cancelled(cancellation)?;
    Ok(result)
}

#[cfg(test)]
mod tests;

mod mssql;
