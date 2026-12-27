//! Explicit local originals enter the existing scan owner; ordinary scans never open an Outbox.
use clap::{Arg, ArgMatches, Args, Command, FromArgMatches};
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
    #[arg(long, value_name = "DIRECTORY", requires = "captured_original", help = culprit_model::t!("cli.scan.evidence_outbox"))]
    evidence_outbox: Option<PathBuf>,
    #[command(flatten)]
    saved: SavedCapture,
}

/// Which saved capture was named. There is one option for each that a scan can carry, and only one may be given.
#[derive(Default)]
struct SavedCapture(Option<(String, ScanAttachment)>);

impl Args for SavedCapture {
    fn augment_args(command: Command) -> Command {
        ScanAttachment::options().fold(command, |command, option| {
            command.arg(
                Arg::new(option.name)
                    .long(option.name)
                    .group("captured_original")
                    .value_name("OBSERVATION")
                    .requires("evidence_outbox")
                    .help(culprit_model::i18n::t(option.help, &[])),
            )
        })
    }

    fn augment_args_for_update(command: Command) -> Command {
        Self::augment_args(command)
    }
}

impl FromArgMatches for SavedCapture {
    fn from_arg_matches(matches: &ArgMatches) -> std::result::Result<Self, clap::Error> {
        let given = |name| matches.get_one::<String>(name).cloned();
        Ok(Self(ScanAttachment::options().find_map(|option| Some((given(option.name)?, option.attachment)))))
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> std::result::Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct CapturedOriginal<'a> {
    observation_id: &'a str,
    attachment: ScanAttachment,
}
impl CapturedScanArgs {
    fn original(&self) -> Option<CapturedOriginal<'_>> {
        let (observation_id, attachment) = self.saved.0.as_ref()?;
        Some(CapturedOriginal { observation_id, attachment: *attachment })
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
    match (&args.captured.evidence_outbox, args.captured.original()) {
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
