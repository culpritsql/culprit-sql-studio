//! Reconcile local journals with their remote namespace before granting the writer a diagnostic epoch.

use super::{CollectorConfig, ServiceRun, recovery, synthesis};
use crate::collector::{
    capture::CaptureAdmission,
    delivery::{
        journal::{DeliveryHealthReader, DeliveryJournal},
        object_store::ObjectRecoveryStore,
        recovery::{RecoveryStore, unreachable},
        restore::{diagnostic_heads_page, diagnostic_inputs_page},
        worker::DeliveryJournals,
    },
    diagnostics::{DiagnosticPolicies, drain_pending},
    outbox::{Outbox, OutboxBeside, diagnostic_types::controller_target, records::diagnostics::place},
    service::{DeliveryJournalRole, ServiceReporter, recover_outbox, report_saved_quarantines},
    synthesis::AutomaticSynthesis,
};
use culprit_collector::{
    ending::Ended,
    failing::{Failed, Stage, is_its_own},
};
use culprit_core::{
    evidence::{NativeRange, RangeManifest},
    telemetry::BuiltinCaptureFiles,
};
use culprit_evidence::delivery::{
    contract::Contract, heads::DiagnosticHead, mutations::Fence, recovery::RecoveryRead as _,
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{MAX_CURSOR_BYTES, collector_fleet::MAX_FLEET_TARGETS};
use std::{collections::BTreeSet, path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub struct RecoveredOutbox {
    pub outbox: Outbox,
    pub fence: Fence,
    pub restoration: Restoration,
}

impl RecoveredOutbox {
    pub async fn enable_capture(&mut self) -> Result<()> {
        self.outbox.begin_remote_epoch(&self.fence, self.restoration.high_sequence).await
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

/// Cancellation settles any write already in progress. The archive that can make room starts only after this, so what a
/// full queue has no room for is left to `finish_pending`.
pub async fn recover(
    run: &ServiceRun<'_>,
    admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
    store: &ObjectRecoveryStore,
    contract: &Contract,
    automatic: &AutomaticSynthesis,
) -> Result<Option<(RecoveredOutbox, Journals)>> {
    let (outbox, journals) = open_state(run.config, admission, contract, store.id()).await?;
    let records = outbox.records().clone();
    // A run with a fixed amount of work starts as often as somebody asks for it.
    let is_service = run.max_work.is_none();
    if is_service {
        records.starts(run.observed.health.began_ms()?).await?;
        run.observed.health.runs(records.known_runs())?;
    }
    records.step(is_service, recover_from_state(run, outbox, journals, store, automatic).await).await
}

async fn recover_from_state(
    run: &ServiceRun<'_>,
    mut outbox: Outbox,
    journals: Journals,
    store: &ObjectRecoveryStore,
    automatic: &AutomaticSynthesis,
) -> Result<Option<(RecoveredOutbox, Journals)>> {
    let ServiceRun { config, observed, cancellation, .. } = run;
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
    let restoration = Restoration::plan(&outbox, store, cancellation).await?;
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    outbox.begin_diagnostic_epoch(&fence, restoration.high_sequence).await?;
    let writer = RecoveredOutbox { outbox, fence, restoration };
    Ok((!cancellation.is_cancelled()).then_some((writer, journals)))
}

const ANALYZE_AGAIN_AFTER: Duration = Duration::from_secs(60);
/// The archive answered at the start, so whatever is missing now is probably back soon.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(10);

/// Brings back what the archive has while every database is read. It ends only with the run.
pub(super) async fn bring_back(
    outbox: OutboxBeside,
    restoration: &mut Restoration,
    store: &dyn RecoveryStore<NativeRange>,
    cancellation: &CancellationToken,
) -> Result<(), Ended> {
    let mut freed = outbox.room_freed();
    while !cancellation.is_cancelled() && !restoration.is_finished() {
        freed.mark_unchanged();
        let advanced = match restoration.advance(&outbox, store, cancellation).await {
            // The service reports a silent archive and a full queue.
            Err(error) if unreachable(&error) || outbox.refused_for_room(&error) => Ok(()),
            result => result,
        };
        outbox.records().turn(Stage::Restore, true, advanced).await?;
        if !restoration.is_finished() {
            tokio::select! { biased;
                _ = cancellation.cancelled() => {},
                _ = freed.changed() => {},
                _ = tokio::time::sleep(ASK_AGAIN_AFTER) => {},
            }
        }
    }
    cancellation.cancelled().await;
    Ok(())
}

/// The same for work that no reads follow, or that has to be done before the first of them. Delivery makes the room.
/// Without a fleet nothing else makes the diagnoses.
pub(super) async fn finish_pending(
    outbox: &mut Outbox,
    restoration: &mut Restoration,
    policies: &DiagnosticPolicies,
    store: &ObjectRecoveryStore,
    has_fleet: bool,
    max_work: Option<u32>,
    cancellation: &CancellationToken,
) -> Result<(), Ended> {
    let mut freed = outbox.room_freed();
    loop {
        // As at the start, a service waits for the archive and finite work reports the error.
        let settled = restoration.settle(outbox, policies, store, has_fleet, cancellation).await;
        let settled =
            settled.or_else(|error| if max_work.is_none() && unreachable(&error) { Ok(()) } else { Err(error) });
        outbox.records().turn(Stage::Restore, max_work.is_none(), settled).await?;
        if cancellation.is_cancelled() || has_fleet && restoration.is_finished() {
            return Ok(());
        }
        tokio::select! { biased;
            _ = cancellation.cancelled() => {},
            _ = freed.changed() => {},
            _ = tokio::time::sleep(ANALYZE_AGAIN_AFTER) => {},
        }
    }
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

/// What the archive still has to give back to this queue. A full queue takes the rest when delivery has made room.
pub struct Restoration {
    /// Of the whole archive, so it is known before anything is restored.
    pub(super) high_sequence: u64,
    /// The last diagnosis of each database.
    heads: Vec<DiagnosticHead>,
    /// Samples without a diagnosis in the archive, oldest first.
    samples: Vec<Sample>,
}

struct Sample {
    /// None if nothing says it. Then it holds up no other.
    target: Option<String>,
    place: Option<i64>,
    manifest: RangeManifest,
}
impl Sample {
    fn new(manifest: RangeManifest) -> Self {
        let target = controller_target(&manifest.source, manifest.investigation.as_ref());
        let target = target.and_then(|target| target.telemetry_id()).ok();
        Self { target, place: place(manifest.capture.revision.as_ref()).ok(), manifest }
    }
}

impl Restoration {
    /// The start waits for these lists. The highest number of a capture keeps the numbers of the new ones apart, and the
    /// rest says which databases have a diagnosis or a sample only there.
    pub async fn plan(
        outbox: &Outbox,
        store: &dyn RecoveryStore<NativeRange>,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let queue = outbox.recovery_store_id();
        let mut plan = Self { high_sequence: 0, heads: vec![], samples: vec![] };
        let mut pages = Pages::default();
        while !cancellation.is_cancelled() {
            let page = diagnostic_heads_page(queue, store, pages.cursor.as_deref(), RESTORE_PAGE_ROWS).await?;
            plan.high_sequence = plan.high_sequence.max(page.high_sequence);
            for head in page.heads {
                if !is_here(outbox.holds_diagnosis(&head).await)? {
                    plan.heads.push(head);
                }
            }
            if !pages.turn(page.next_cursor)? {
                break;
            }
        }
        let mut pages = Pages::default();
        while !cancellation.is_cancelled() {
            let page = diagnostic_inputs_page(queue, store, pages.cursor.as_deref(), RESTORE_PAGE_ROWS).await?;
            for manifest in page.ranges {
                if !is_here(recovery::holds_original(outbox, &manifest).await)? {
                    plan.samples.push(Sample::new(manifest));
                }
            }
            if !pages.turn(page.next_cursor)? {
                break;
            }
        }
        let returning = outbox.returning();
        for head in &plan.heads {
            returning.owes_diagnosis(&head.target.telemetry_id()?);
        }
        for Sample { target, place, .. } in &plan.samples {
            target.iter().for_each(|target| returning.owes_sample(target, *place));
        }
        outbox.restores(!plan.is_finished()).await?;
        Ok(plan)
    }

    pub fn is_finished(&self) -> bool {
        self.heads.is_empty() && self.samples.is_empty()
    }

    /// Goes on where the last call ended, so nothing is restored or reported twice. What fails rests, and the others go
    /// on. An error says that for now nothing can come back.
    pub async fn advance(
        &mut self,
        outbox: &Outbox,
        store: &dyn RecoveryStore<NativeRange>,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        if self.is_finished() {
            return Ok(());
        }
        let returning = outbox.returning();
        let mut next = 0;
        while let Some(head) = self.heads.get(next).filter(|_| !cancellation.is_cancelled()) {
            let piece = &head.capture.capture.observation_id;
            if is_settled(outbox, piece, recovery::restore_head(outbox, store, head)).await? {
                returning.settled_diagnosis(&head.target.telemetry_id()?);
                self.heads.remove(next);
            } else {
                next += 1;
            }
        }
        let (mut next, mut behind) = (0, BTreeSet::new());
        while let Some(sample) = self.samples.get(next).filter(|_| !cancellation.is_cancelled()) {
            let target = sample.target.as_ref();
            // Without the last diagnosis of its database, a sample would begin a new history.
            let waits = target.is_some_and(|target| returning.is_missing_diagnosis(target) || behind.contains(target));
            let piece = &sample.manifest.capture.observation_id;
            if !waits && is_settled(outbox, piece, recovery::restore_original(outbox, store, &sample.manifest)).await? {
                target.iter().for_each(|target| returning.settled_sample(target, sample.place));
                self.samples.remove(next);
            } else {
                behind.extend(target.cloned());
                next += 1;
            }
        }
        if self.is_finished() {
            outbox.restores(false).await?;
        }
        Ok(())
    }

    /// Restores what the queue has room for and diagnoses what it holds. Whatever doesn't fit yet stays for the next call.
    /// `polls_follow`: once everything is restored, the diagnoses can wait for the gaps between the polls.
    async fn settle(
        &mut self,
        outbox: &mut Outbox,
        policies: &DiagnosticPolicies,
        store: &dyn RecoveryStore<NativeRange>,
        polls_follow: bool,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        match self.advance(outbox, store, cancellation).await {
            Err(error) if outbox.refused_for_room(&error) => {}
            result => result?,
        }
        if !(polls_follow && self.is_finished()) {
            match drain_pending(outbox, policies, cancellation, Some(store)).await {
                Err(error) if outbox.refused_for_room(&error) => {}
                result => result?,
            }
        }
        Ok(())
    }
}

/// What can't be read here has to come back like something that is missing.
fn is_here(held: Result<bool>) -> Result<bool> {
    match held {
        Err(error) if is_its_own(&error) => Ok(false),
        held => held,
    }
}

/// Whether this one is done. One that can't be restored is tried again a few times. Then it stays in the archive alone,
/// and its database begins a new history: without this end its new samples would never be diagnosed.
async fn is_settled(outbox: &Outbox, piece: &str, restore: impl Future<Output = Result<()>>) -> Result<bool> {
    if outbox.records().waits(Stage::Restore, piece) {
        return Ok(false);
    }
    match restore.await {
        Ok(()) => outbox.records().went_well(Stage::Restore, piece).await.map(|()| true),
        Err(error) if is_its_own(&error) => {
            Ok(outbox.records().failed(Failed::new(Stage::Restore, piece), &error).await?.is_given_up())
        }
        Err(error) => Err(error),
    }
}

/// Where a list of the archive goes on.
#[derive(Default)]
struct Pages {
    cursor: Option<String>,
    visited: BTreeSet<String>,
}

impl Pages {
    /// Whether another page follows. A list that repeats itself would never end.
    fn turn(&mut self, next: Option<String>) -> Result<bool> {
        if let Some(next) = &next
            && (next.len() > MAX_CURSOR_BYTES
                || !self.visited.insert(next.clone())
                || self.visited.len() == MAX_RESTORE_PAGES)
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        self.cursor = next;
        Ok(self.cursor.is_some())
    }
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

#[cfg(test)]
mod tests;
