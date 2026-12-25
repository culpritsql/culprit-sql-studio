//! The host composes source and delivery lifetimes; neither loop owns or cancels the other's I/O future.
use crate::collector::delivery::worker::DeliveryWorker;
use crate::collector::fleet::{FleetRunner, PlannedWait};
use crate::collector::lifecycle::with_background;
use crate::collector::outbox::{Outbox, OutboxDelivery};
use culprit_collector::ending::Ended;
use culprit_model::{Error, Result};
use culprit_protocol::{FleetCollectionEvent, FleetSummary, OutboxRecovery, RangeDomain};
use tokio_util::sync::CancellationToken;

pub use culprit_collector::failing::Stage;
pub use culprit_collector::service::{
    ArchiveOutage, CLOCK_MOVED_BACK, DatabaseChange, DeliveryJournalRole, FailedWork, GroupWait, ServiceReporter,
    SourceNotice, UnreadableRecord, UnusableEvidence, WaitReason, database_text, name_text, report_saved_quarantines,
    run_delivery,
};

mod lost_answers;
pub use lost_answers::LostAnswers;

/// Report the committed state once, including rows quarantined by this recovery.
pub async fn recover_outbox(outbox: &mut Outbox, reporter: &dyn ServiceReporter) -> Result<OutboxRecovery> {
    let recovery = outbox.recover().await?;
    let saved = outbox.saved_quarantines().await?;
    if !saved.entries.is_empty() {
        reporter.saved_outbox_quarantines(&saved.entries, &saved.quarantine_rules, saved.omitted)?;
    }
    let discarded = outbox.discarded_quarantines().await?;
    if !discarded.is_empty() {
        reporter.discarded_quarantines(&discarded)?;
        outbox.forget_discarded_quarantines().await?;
    }
    Ok(recovery)
}

/// Reads a fleet and leaves the delivery to others. What earlier runs left is told at the start. What the analysis lost
/// is told behind each read and at the end, also if the run ends with an error.
pub async fn collect_fleet(
    source: &mut FleetRunner<'_>,
    outbox: &OutboxDelivery,
    cancellation: &CancellationToken,
    max_work: Option<u32>,
    reporter: &dyn ServiceReporter,
    mut report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
) -> Result<FleetSummary> {
    for (connection, held) in outbox.held_captures().await? {
        reporter.captures_held(&connection, held)?;
    }
    let mut lost = LostAnswers::default();
    let behind_a_read = |event: &FleetCollectionEvent| {
        report(event)?;
        lost.tell(outbox, reporter)
    };
    let notice = |notice: &SourceNotice| reporter.source_notice(notice);
    let collected = source.run_reporting(cancellation, max_work, |_| Ok(()), notice, behind_a_read).await;
    let told = lost.tell(outbox, reporter);
    let summary = collected.map_err(Error::from)?;
    told.map(|()| summary)
}

pub struct CollectorService<'a, D: RangeDomain + PartialEq> {
    source: FleetRunner<'a>,
    delivery: DeliveryWorker<'a, D>,
}
impl<'a, D: RangeDomain + PartialEq> CollectorService<'a, D> {
    pub fn new(source: FleetRunner<'a>, delivery: DeliveryWorker<'a, D>) -> Self {
        Self { source, delivery }
    }
    /// Stop admitting new work, settle the current native operation and the current delivery transition,
    /// then return. Undelivered committed work remains durable; shutdown does not wait for a healthy target.
    pub async fn run(
        &mut self,
        cancellation: &CancellationToken,
        max_work: Option<u32>,
        reporter: &dyn ServiceReporter,
    ) -> Result<FleetSummary, Ended> {
        let source = self.source.run_reporting(
            cancellation,
            max_work,
            |wait| match wait {
                PlannedWait::Retry(retry) => reporter.restored_retry(retry),
                PlannedWait::Turn(rest) => reporter.resting(rest),
            },
            |notice| reporter.source_notice(notice),
            |event| reporter.collection(event),
        );
        let delivery = run_delivery(&mut self.delivery, cancellation, reporter);
        with_background(cancellation, source, delivery).await
    }
}
