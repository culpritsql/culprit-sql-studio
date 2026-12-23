//! Reconcile local journals with their remote namespace before granting the writer a diagnostic epoch.

use super::{CollectorConfig, ServiceRun, recovery, synthesis};
use crate::collector::{
    capture::CaptureAdmission,
    delivery::{
        journal::{DeliveryHealthReader, DeliveryJournal},
        object_store::ObjectRecoveryStore,
        recovery::RecoveryStore,
        restore::{restore_diagnostic_inputs_page, restore_diagnostics_page},
        worker::DeliveryJournals,
    },
    diagnostics::{DiagnosticPolicies, drain_pending},
    outbox::Outbox,
    service::{DeliveryJournalRole, ServiceReporter, recover_outbox, report_saved_quarantines},
    synthesis::AutomaticSynthesis,
};
use culprit_core::{evidence::NativeRange, telemetry::BuiltinCaptureFiles};
use culprit_evidence::delivery::{contract::Contract, mutations::Fence, recovery::RecoveryRead as _};
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::{MAX_CURSOR_BYTES, collector_fleet::MAX_FLEET_TARGETS};
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub struct RecoveredOutbox {
    pub outbox: Outbox,
    pub fence: Fence,
    high_sequence: u64,
}

impl RecoveredOutbox {
    pub async fn enable_capture(&mut self) -> Result<()> {
        self.outbox.begin_remote_epoch(&self.fence, self.high_sequence).await
    }
}

pub struct Backlogs {
    pub archive: DeliveryHealthReader,
    pub analytical: DeliveryHealthReader,
}

pub struct Journals {
    pub archive: DeliveryJournal,
    pub analytical: DeliveryJournal,
}

impl Journals {
    fn open(state: &Path, contract: &Contract, store_id: &str) -> Result<Self> {
        let delivery_path = state.join("delivery");
        let archive_path = state.join("archive");
        let resume = |path: &Path| existing(path, || DeliveryJournal::open_for_store(path, contract.clone(), store_id));
        let analytical = resume(&delivery_path)?;
        let archive = resume(&archive_path)?;
        Ok(Self {
            analytical: analytical.map_or_else(|| DeliveryJournal::create(&delivery_path, contract.clone()), Ok)?,
            archive: archive.map_or_else(|| DeliveryJournal::create(&archive_path, contract.clone()), Ok)?,
        })
    }

    async fn report_quarantines(&self, reporter: &dyn ServiceReporter) -> Result<()> {
        report_saved_quarantines(&self.archive, DeliveryJournalRole::Archive, reporter).await?;
        report_saved_quarantines(&self.analytical, DeliveryJournalRole::Delivery, reporter).await
    }

    async fn bind(&self, store_id: &str) -> Result<()> {
        self.archive.bind_store(store_id).await?;
        self.analytical.bind_store(store_id).await
    }

    /// Taken before the writers, which borrow the journals for as long as delivery runs.
    pub fn backlogs(&self) -> Backlogs {
        Backlogs { archive: self.archive.health_reader(), analytical: self.analytical.health_reader() }
    }

    pub fn writers(&mut self) -> DeliveryJournals<'_> {
        DeliveryJournals { archive: &mut self.archive, analytical: &mut self.analytical }
    }
}

/// How many ranges the next start sends again, because delivery had set them aside.
pub async fn send_again(state: &Path, contract: &Contract) -> Result<u32> {
    let path = state.join("delivery");
    match existing(&path, || DeliveryJournal::open(&path, contract.clone()))? {
        Some(journal) => journal.forget_quarantined().await,
        None => Ok(0),
    }
}

/// Cancellation settles any write already in progress. Only a fully restored epoch can reach activation.
pub async fn recover(
    run: &ServiceRun<'_>,
    admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
    store: &ObjectRecoveryStore,
    contract: &Contract,
    automatic: &AutomaticSynthesis,
) -> Result<Option<(RecoveredOutbox, Journals)>> {
    let config = run.config;
    let observed = &run.observed;
    let cancellation = run.cancellation;
    let (mut outbox, journals) = open_state(config, admission, contract, store.id()).await?;
    recover_outbox(&mut outbox, observed.delegate).await?;
    outbox.set_limits(&config.limits).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    synthesis::install(&mut outbox, automatic, cancellation).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    observed.health.synthesis_registered()?;

    journals.report_quarantines(observed.delegate).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    journals.bind(store.id()).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let fence = store.acquire().await?;
    let high_sequence = restore_diagnostic_state(&mut outbox, store, cancellation).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    outbox.begin_diagnostic_epoch(&fence, high_sequence).await?;
    let policies = DiagnosticPolicies::from_inventory(&config.inventory, &config.shard)?;
    match drain_pending(&mut outbox, &policies, cancellation, Some(store)).await {
        // The archive that can make room starts only after this. The diagnosis stays pending until then.
        Err(error) if outbox.refused_for_room(&error) => {}
        result => result?,
    }
    let writer = RecoveredOutbox { outbox, fence, high_sequence };
    Ok((!cancellation.is_cancelled()).then_some((writer, journals)))
}

const ANALYZE_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// Without a fleet, nothing else returns to a diagnosis that a full queue or a silent archive left pending at startup.
pub(super) async fn finish_pending(
    outbox: &mut Outbox,
    config: &CollectorConfig,
    store: &ObjectRecoveryStore,
    cancellation: &CancellationToken,
) -> Result<()> {
    let policies = DiagnosticPolicies::from_inventory(&config.inventory, &config.shard)?;
    let mut freed = outbox.room_freed();
    while !cancellation.is_cancelled() {
        match drain_pending(outbox, &policies, cancellation, Some(store)).await {
            Err(error) if outbox.refused_for_room(&error) => {}
            result => result?,
        }
        tokio::select! { biased;
            _ = cancellation.cancelled() => {},
            _ = freed.changed() => {},
            _ = tokio::time::sleep(ANALYZE_AGAIN_AFTER) => {},
        }
    }
    Ok(())
}

/// Never initialize a missing component until every survivor agrees on the namespace.
/// Two remote histories can share the same delivery contract.
async fn open_state(
    config: &CollectorConfig,
    admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
    contract: &Contract,
    store_id: &str,
) -> Result<(Outbox, Journals)> {
    private_state(&config.state)?;
    let path = config.state.join("outbox");
    let outbox = existing(&path, || Outbox::open(admission.clone(), &path))?;
    if let Some(saved) = &outbox {
        saved.require_store(store_id)?;
    }
    let journals = Journals::open(&config.state, contract, store_id)?;
    let outbox = match outbox {
        Some(saved) => saved,
        None => Outbox::create_remote(admission, &path, config.limits.clone(), store_id)?,
    };
    Ok((outbox, journals))
}

fn existing<T>(path: &Path, open: impl FnOnce() -> Result<T>) -> Result<Option<T>> {
    path.try_exists().map_err(|_| storage())?.then(open).transpose()
}

pub(super) const RESTORE_PAGE_ROWS: u32 = 128;
pub(super) const MAX_RESTORE_PAGES: usize = MAX_FLEET_TARGETS;

#[derive(Clone, Copy)]
enum RestorePhase {
    WorkingSet,
    PendingNativeInputs,
}

pub(super) async fn restore_diagnostic_state(
    outbox: &mut Outbox,
    recovery: &dyn RecoveryStore<NativeRange>,
    cancellation: &CancellationToken,
) -> Result<u64> {
    let mut high = 0;
    for phase in [RestorePhase::WorkingSet, RestorePhase::PendingNativeInputs] {
        high = high.max(restore_phase(outbox, recovery, cancellation, phase).await?);
        if cancellation.is_cancelled() {
            break;
        }
    }
    Ok(high)
}

async fn restore_phase(
    outbox: &mut Outbox,
    recovery: &dyn RecoveryStore<NativeRange>,
    cancellation: &CancellationToken,
    phase: RestorePhase,
) -> Result<u64> {
    let mut high = 0;
    let mut cursor = None;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_RESTORE_PAGES {
        if cancellation.is_cancelled() {
            return Ok(high);
        }
        let (next, sequence) = match phase {
            RestorePhase::WorkingSet => {
                let page = restore_diagnostics_page(
                    &mut recovery::OutboxDiagnosticRestore(outbox),
                    recovery,
                    cursor.as_deref(),
                    RESTORE_PAGE_ROWS,
                )
                .await?;
                (page.next_cursor, page.high_sequence)
            }
            RestorePhase::PendingNativeInputs => {
                let page = restore_diagnostic_inputs_page(
                    &mut recovery::OutboxDiagnosticRestore(outbox),
                    recovery,
                    cursor.as_deref(),
                    RESTORE_PAGE_ROWS,
                )
                .await?;
                (page.next_cursor, page.high_sequence)
            }
        };
        high = high.max(sequence);
        let Some(next) = next else {
            return Ok(high);
        };
        if next.len() > MAX_CURSOR_BYTES || !visited.insert(next.clone()) {
            return Err(DeliveryProblem::Integrity.error());
        }
        cursor = Some(next);
    }
    Err(DeliveryProblem::Integrity.error())
}
fn private_state(path: &Path) -> Result<()> {
    if path.try_exists().map_err(|_| storage())?
        && !std::fs::symlink_metadata(path).map_err(|_| storage())?.file_type().is_dir()
    {
        return Err(DeliveryProblem::Integrity.error());
    }
    culprit_admission::durable_fs::create_private_dir(path).map_err(|_| storage())
}
fn storage() -> culprit_model::error::Error {
    DeliveryProblem::Storage.error()
}
