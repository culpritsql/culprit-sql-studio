//! Explicit local originals enter the existing scan owner; ordinary scans never open an Outbox.
use clap::Args;
use culprit_core::Report;
use culprit_model::{
    error::Result,
    error_detail::{CollectionStop, DeliveryProblem},
    limits::OperationGuard,
};
use culprit_native_collector::collector::outbox::CompletedCaptureBudget;
use culprit_workspace::{
    LocalCaptureById, LocalCaptureIdReader, LocalCaptureScan, LocalSavedReport, OutboxLocalCaptureReader,
    ScanAttachment, Workspace,
};
use std::{future::Future, path::PathBuf, pin::Pin};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use culprit_workspace::LocalCaptureByIdRequest;

type ScanTask<'a> = Pin<Box<dyn Future<Output = Result<culprit_workspace::ProviderCall<Box<Report>>>> + 'a>>;

#[derive(Args, Default)]
#[command(group(clap::ArgGroup::new("captured_original").multiple(false)))]
pub(crate) struct CapturedScanArgs {
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.source_overhead.intake"))]
    source_overhead_capture: Option<String>,
    #[arg(long, value_name = "DIRECTORY", requires = "captured_original", help = culprit_model::t!("view.hyperscale_log_components.intake.outbox"))]
    evidence_outbox: Option<PathBuf>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.numa_nodes.intake"))]
    numa_nodes_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.change_capture.history.intake"))]
    cdc_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.change_capture.history.intake"))]
    change_feed_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_model::t!("cli.scan.captured_clerks.observation"))]
    memory_clerks_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_model::t!("view.hyperscale_log_components.intake.observation"))]
    hyperscale_log_components_capture: Option<String>,
    #[arg(long,group="captured_original", value_name = "OBSERVATION", requires = "evidence_outbox", help = culprit_model::t!("view.tempdb_metadata_memory.intake.observation"))]
    tempdb_metadata_memory_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.pool_settings.intake.observation"))]
    pool_settings_capture: Option<String>,
    #[arg(long,group="captured_original",value_name="OBSERVATION",requires="evidence_outbox",help=culprit_model::t!("view.mi_resources.intake"))]
    managed_instance_resources_capture: Option<String>,
}

#[derive(Clone, Copy)]
struct CapturedOriginal<'a> {
    observation_id: &'a str,
    attachment: ScanAttachment,
}
impl CapturedScanArgs {
    fn original(&self) -> Result<Option<CapturedOriginal<'_>>> {
        let mut selected = [
            (self.source_overhead_capture.as_deref(), ScanAttachment::SOURCE_OVERHEAD),
            (self.numa_nodes_capture.as_deref(), ScanAttachment::NUMA_NODES),
            (self.cdc_capture.as_deref(), ScanAttachment::CHANGE_DATA_CAPTURE),
            (self.change_feed_capture.as_deref(), ScanAttachment::CHANGE_FEED),
            (self.memory_clerks_capture.as_deref(), ScanAttachment::MEMORY_CLERKS),
            (self.hyperscale_log_components_capture.as_deref(), ScanAttachment::HYPERSCALE_LOG_COMPONENTS),
            (self.tempdb_metadata_memory_capture.as_deref(), ScanAttachment::TEMPDB_METADATA_MEMORY),
            (self.pool_settings_capture.as_deref(), ScanAttachment::POOL_SETTINGS),
            (self.managed_instance_resources_capture.as_deref(), ScanAttachment::MANAGED_INSTANCE_RESOURCES),
        ]
        .into_iter()
        .filter_map(|(id, attachment)| id.map(|observation_id| CapturedOriginal { observation_id, attachment }));
        let original = selected.next();
        if selected.next().is_some() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(original)
    }
}

pub(crate) fn scan<'a>(
    workspace: &'a Workspace,
    source: &'a mut LocalSavedReport<'_>,
    args: &'a crate::ScanArgs,
    observation: culprit_workspace::ProviderOperationObservation,
) -> ScanTask<'a> {
    Box::pin(scan_body(workspace, source, args, observation))
}
async fn scan_body(
    workspace: &Workspace,
    source: &mut LocalSavedReport<'_>,
    args: &crate::ScanArgs,
    observation: culprit_workspace::ProviderOperationObservation,
) -> Result<culprit_workspace::ProviderCall<Box<Report>>> {
    let options = args.try_snapshot_options()?;
    match (&args.captured.evidence_outbox, args.captured.original()?) {
        (None, None) => {
            boxed_report(source.scan(
                culprit_workspace::ScanRequest { options: &options, query_log: args.query_log.as_deref() },
                observation,
            ))
            .await
        }
        (Some(directory), Some(original)) => {
            let reader = OutboxLocalCaptureReader::directory(
                directory.clone(),
                CompletedCaptureBudget::default(),
                workspace.shared_roster(),
            )?;
            let cancellation = CancellationToken::new();
            let action = captured_scan(source, args, &reader, original, &cancellation, observation);
            crate::collection_shutdown::run(&cancellation, action).await
        }
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

fn captured_scan<'a>(
    source: &'a LocalSavedReport<'_>,
    args: &'a crate::ScanArgs,
    reader: &'a dyn LocalCaptureIdReader,
    original: CapturedOriginal<'a>,
    cancellation: &'a CancellationToken,
    observation: culprit_workspace::ProviderOperationObservation,
) -> ScanTask<'a> {
    Box::pin(captured_scan_body(source, args, reader, original, cancellation, observation))
}
async fn captured_scan_body(
    source: &LocalSavedReport<'_>,
    args: &crate::ScanArgs,
    reader: &dyn LocalCaptureIdReader,
    original: CapturedOriginal<'_>,
    cancellation: &CancellationToken,
    observation: culprit_workspace::ProviderOperationObservation,
) -> Result<culprit_workspace::ProviderCall<Box<Report>>> {
    let route = source.capture_local_scan(original.attachment);
    let captured = read(&route, reader, original.observation_id, cancellation).await?;
    let options = args.try_snapshot_options()?;
    scan_until_cancelled(cancellation, || route.attach(&options, args.query_log.as_deref(), captured, observation))
        .await
}

/// The selected public scan may return a large Report; only this adapter transports it into CLI ownership.
fn boxed_report<'a>(
    work: impl Future<Output = Result<culprit_workspace::ProviderCall<Box<Report>>>> + 'a,
) -> ScanTask<'a> {
    Box::pin(work)
}

async fn scan_until_cancelled<T, F>(cancellation: &CancellationToken, start: impl FnOnce() -> F) -> Result<T>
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

fn ensure_not_cancelled(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() { Err(CollectionStop::Cancelled.error()) } else { Ok(()) }
}

async fn read(
    route: &LocalCaptureScan<'_>,
    reader: &dyn LocalCaptureIdReader,
    observation_id: &str,
    cancellation: &CancellationToken,
) -> Result<LocalCaptureById> {
    let guard = OperationGuard::new(reader.timeout())?;
    let reading = reader.analyze(route.request(observation_id, guard.handle()));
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
