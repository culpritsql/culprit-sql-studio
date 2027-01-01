//! Service health combines durable backlogs and live collection and delivery events.

use super::restore::Backlogs;
use crate::collector::{
    delivery::{columns::Obstacles, object_store::ObjectRecoveryStore, recovery::RecoveryStore as _},
    health::CollectorHealth,
    outbox::OutboxDelivery,
    service::{ArchiveOutage, LostAnswers, ServiceReporter, UnusableEvidence},
};
use culprit_collector::{
    ending::Ended,
    failing::Stage,
    service::{FailedWork, SourceNotice},
};
use culprit_model::{ErrorDetail, Result};
use culprit_protocol::{
    DeliveryEntry, DiagnosisRefusal, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures,
    MonitoringEnrollmentSummary, MonitoringGap, QuarantinedCapture, UnreadDatabase,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const REPORT_INTERVAL: Duration = Duration::from_secs(300);
const REMINDER: Duration = Duration::from_secs(600);

/// Tells the operator when the archive stops answering, once more every ten minutes, and when it answers. Whether it
/// is silent or lets nobody in calls for different help, so a change between the two is told at once.
#[derive(Default)]
pub(super) struct ArchiveNotice {
    told: Option<(tokio::time::Instant, bool)>,
}
impl ArchiveNotice {
    pub fn update(&mut self, observed: &ObservedReporter<'_>, outage: Option<ArchiveOutage>) -> Result<()> {
        observed.health.archive(outage.as_ref())?;
        let is_refused = outage.as_ref().map(|outage| outage.sign_in.is_some());
        let is_known = match self.told {
            Some((at, told)) => is_refused == Some(told) && at.elapsed() < REMINDER,
            None => outage.is_none(),
        };
        if is_known {
            return Ok(());
        }
        self.told = is_refused.map(|refused| (tokio::time::Instant::now(), refused));
        observed.delegate.archive(outage)
    }
}

pub struct ObservedReporter<'a> {
    pub health: &'a CollectorHealth,
    pub delegate: &'a dyn ServiceReporter,
}
impl ServiceReporter for ObservedReporter<'_> {
    fn restored_retry(&self, retry: FleetScheduleRetry<'_>) -> Result<()> {
        self.health.restored_retry(retry)?;
        self.delegate.restored_retry(retry)
    }
    fn resting(&self, rest: Duration) -> Result<()> {
        self.health.resting(rest)?;
        self.delegate.resting(rest)
    }
    fn work_failed(&self, work: &FailedWork) -> Result<()> {
        self.delegate.work_failed(work)
    }
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        self.delegate.enrollment(summary)
    }
    fn synthesis(&self, turn: &crate::collector::synthesis::SynthesisTurn) -> Result<()> {
        self.delegate.synthesis(turn)
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.health.source_notice(notice)?;
        self.delegate.source_notice(notice)
    }
    fn outbox_full(&self, error: &culprit_model::error::Error, held: HeldCaptures) -> Result<()> {
        self.delegate.outbox_full(error, held)
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        self.delegate.outbox_unconfirmed(captures)
    }
    fn captures_held(&self, connection: &str, held: HeldCaptures) -> Result<()> {
        self.delegate.captures_held(connection, held)
    }
    fn outbox_context_dropped(&self, kinds: &BTreeMap<String, u32>) -> Result<()> {
        self.delegate.outbox_context_dropped(kinds)
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        let gap = self.health.collection(event)?;
        self.delegate.collection(event)?;
        gap.map_or(Ok(()), |gap| self.monitoring_gap(&gap))
    }
    fn monitoring_gap(&self, gap: &MonitoringGap) -> Result<()> {
        self.delegate.monitoring_gap(gap)
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.delegate.diagnosis_refused(connection, refusal, samples)
    }
    fn evidence_unusable(&self, evidence: &UnusableEvidence) -> Result<()> {
        self.health.unusable_evidence(&evidence.connection, evidence.problem)?;
        self.delegate.evidence_unusable(evidence)
    }
    fn capture_quarantined(&self, capture: &QuarantinedCapture) -> Result<()> {
        self.delegate.capture_quarantined(capture)
    }
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        self.health.delivery(&result)?;
        self.delegate.delivery(previous, result)
    }
}

pub(super) struct HealthSources {
    outbox: OutboxDelivery,
    recovery: Arc<ObjectRecoveryStore>,
    backlogs: Backlogs,
    obstacles: Obstacles,
    store: &'static str,
}

impl HealthSources {
    pub fn new(
        outbox: OutboxDelivery,
        recovery: Arc<ObjectRecoveryStore>,
        backlogs: Backlogs,
        obstacles: Obstacles,
        store: &'static str,
    ) -> Self {
        Self { outbox, recovery, backlogs, obstacles, store }
    }

    pub async fn refresh(
        &self,
        observed: &ObservedReporter<'_>,
        state: &std::path::Path,
        cancellation: &CancellationToken,
    ) -> Result<(), Ended> {
        let mut told = Told::default();
        let mut next_report = tokio::time::Instant::now();
        while !cancellation.is_cancelled() {
            let looked = self.look(observed, &mut told).await;
            let report = if tokio::time::Instant::now() >= next_report {
                next_report = tokio::time::Instant::now() + REPORT_INTERVAL;
                self.report(observed, state, looked.is_ok()).await
            } else {
                Ok(())
            };
            self.outbox.records().turn(Stage::Health, true, looked.and(report)).await?;
            // Last, so that it also says why the look failed.
            let failing =
                [self.outbox.records().failing(), self.backlogs.archive.failing(), self.backlogs.analytical.failing()];
            _ = observed.health.failing(failing, culprit_collector::clock::now().timestamp_millis());
            _ = observed.health.runs(self.outbox.records().known_runs());
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                _ = tokio::time::sleep(HEALTH_REFRESH_INTERVAL) => {}
            }
        }
        Ok(())
    }

    // Workers have stopped. Read the local queues once more without replaying notices or writing service records.
    pub(super) async fn stopped(&self, observed: &ObservedReporter<'_>, state: &std::path::Path) -> Result<()> {
        let refreshed = async {
            observed.health.outbox(&self.outbox.status(1, None).await?)?;
            self.backlogs(observed.health).await
        }
        .await;
        self.report(observed, state, refreshed.is_ok()).await
    }

    async fn report(&self, observed: &ObservedReporter<'_>, state: &std::path::Path, refreshed: bool) -> Result<()> {
        let sample = super::resources::sample(state).await;
        let status = observed.health.status(sample, refreshed)?;
        observed.delegate.periodic(&status)
    }

    async fn look(&self, observed: &ObservedReporter<'_>, told: &mut Told) -> Result<()> {
        let health = observed.health;
        let silence = self.recovery.silence();
        let outage = silence.map(|silence| ArchiveOutage {
            lasted: silence.since.elapsed(),
            awaited: None,
            sign_in: silence.sign_in,
        });
        told.archive.update(observed, outage)?;
        let status = self.outbox.status(1, None).await?;
        if status.unconfirmed_sources > 0 && status.unconfirmed_sources != told.unconfirmed {
            observed.outbox_unconfirmed(status.unconfirmed_sources)?;
        }
        told.unconfirmed = status.unconfirmed_sources;
        if status.dropped_context != told.dropped {
            if !status.dropped_context.is_empty() {
                observed.outbox_context_dropped(&status.dropped_context)?;
            }
            told.dropped.clone_from(&status.dropped_context);
        }
        let refusal = self.outbox.refusal();
        health.outbox_refusal(refusal.as_ref())?;
        if let Some(error) = refusal {
            let state = (error.detail, status.held());
            // A queue near its limit is refused and freed many times a minute, which is still one message.
            if told.refusal.as_ref().is_none_or(|(last, at)| *last != state || at.elapsed() >= REMINDER) {
                observed.outbox_full(&error, state.1)?;
                told.refusal = Some((state, tokio::time::Instant::now()));
            }
        }
        health.outbox(&status)?;
        health.returning(self.outbox.returning().databases())?;
        health.standstills(self.outbox.records().standstills())?;
        let unread = health.unread()?;
        if told.unread.as_ref() != Some(&unread) {
            self.outbox.records().unread(&unread).await?;
            told.unread = Some(unread);
        }
        health.stale_input(self.outbox.stale_input().await?)?;
        for ((connection, _), refused) in self.outbox.refused_diagnoses() {
            health.refused_diagnosis(&connection, &refused.newest, refused.samples)?;
        }
        told.lost.tell(&self.outbox, observed)?;
        health.archive_root(self.recovery.root_bytes())?;
        health.missing_columns(self.obstacles.columns())?;
        health.unverified_columns(self.obstacles.unverified_columns())?;
        health.warehouse_sign_in(self.store, self.obstacles.sign_in())?;
        self.backlogs(health).await
    }

    async fn backlogs(&self, health: &CollectorHealth) -> Result<()> {
        health.archive_backlog(self.backlogs.archive.backlog().await?)?;
        health.backlog(self.store, self.backlogs.analytical.backlog().await?, self.recovery.undelivered())
    }
}

/// What the operator knows already.
#[derive(Default)]
struct Told {
    archive: ArchiveNotice,
    lost: LostAnswers,
    unconfirmed: u32,
    dropped: BTreeMap<String, u32>,
    /// None until the first look, because the saved list is of the run before.
    unread: Option<Vec<UnreadDatabase>>,
    refusal: Option<((Option<ErrorDetail>, HeldCaptures), tokio::time::Instant)>,
}

#[cfg(test)]
mod tests;
