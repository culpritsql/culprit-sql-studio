//! Service health combines durable backlogs and live collection and delivery events.

use super::restore::Backlogs;
use crate::collector::{
    delivery::{columns::Obstacles, object_store::ObjectRecoveryStore, recovery::RecoveryStore as _},
    health::CollectorHealth,
    outbox::{OutboxDelivery, RefusedDiagnoses},
    service::{ArchiveOutage, ServiceReporter},
};
use culprit_collector::service::SourceNotice;
use culprit_model::Result;
use culprit_protocol::{
    DeliveryEntry, DiagnosisRefusal, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures,
    MonitoringEnrollmentSummary, MonitoringGap,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const REMINDER: Duration = Duration::from_secs(600);
const REFUSAL_REMINDER: Duration = Duration::from_secs(24 * 3_600);

/// Tells the operator when the archive stops answering, once more every ten minutes, and when it answers.
#[derive(Default)]
pub(super) struct ArchiveNotice {
    told: Option<tokio::time::Instant>,
}
impl ArchiveNotice {
    pub fn update(&mut self, observed: &ObservedReporter<'_>, outage: Option<ArchiveOutage>) -> Result<()> {
        observed.health.archive(outage.as_ref())?;
        let known = match self.told {
            Some(at) => outage.is_some() && at.elapsed() < REMINDER,
            None => outage.is_none(),
        };
        if known {
            return Ok(());
        }
        self.told = outage.is_some().then(tokio::time::Instant::now);
        observed.delegate.archive(outage)
    }
}

/// Tells the operator once per connection and reason, and again a day later if there are more by then. Lost history
/// can touch every sample of a database for as long as an incident lasts, and the metric counts them.
#[derive(Default)]
struct RefusalNotice {
    told: BTreeMap<(String, DiagnosisRefusal), (u64, tokio::time::Instant)>,
}
impl RefusalNotice {
    fn update(&mut self, observed: &ObservedReporter<'_>, refused: RefusedDiagnoses) -> Result<()> {
        for (key, samples) in refused {
            let (connection, refusal) = &key;
            observed.health.refused_diagnosis(connection, refusal, samples)?;
            if self.told.get(&key).is_none_or(|(told, at)| *told != samples && at.elapsed() >= REFUSAL_REMINDER) {
                observed.delegate.diagnosis_refused(connection, refusal, samples)?;
                self.told.insert(key, (samples, tokio::time::Instant::now()));
            }
        }
        Ok(())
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
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        let gap = self.health.collection(event)?;
        self.delegate.collection(event)?;
        gap.map_or(Ok(()), |gap| self.monitoring_gap(&gap))
    }
    fn monitoring_gap(&self, gap: &MonitoringGap) -> Result<()> {
        self.delegate.monitoring_gap(gap)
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

    pub async fn refresh(&self, observed: &ObservedReporter<'_>, cancellation: &CancellationToken) -> Result<()> {
        let health = observed.health;
        let (mut reported, mut unconfirmed) = (None::<(_, tokio::time::Instant)>, 0);
        let (mut archive, mut refusals) = (ArchiveNotice::default(), RefusalNotice::default());
        while !cancellation.is_cancelled() {
            let silence = self.recovery.silence();
            let outage = silence.map(|silence| ArchiveOutage {
                lasted: silence.since.elapsed(),
                collecting: true,
                sign_in: silence.sign_in,
            });
            archive.update(observed, outage)?;
            let status = self.outbox.status(1, None).await?;
            if status.unconfirmed_sources > 0 && status.unconfirmed_sources != unconfirmed {
                observed.outbox_unconfirmed(status.unconfirmed_sources)?;
            }
            unconfirmed = status.unconfirmed_sources;
            let refusal = self.outbox.refusal();
            health.outbox_refusal(refusal.as_ref())?;
            if let Some(error) = refusal {
                let state = (error.detail, status.held());
                // A queue near its limit is refused and freed many times a minute, which is still one message.
                if reported.as_ref().is_none_or(|(last, at)| *last != state || at.elapsed() >= REMINDER) {
                    observed.outbox_full(&error, state.1)?;
                    reported = Some((state, tokio::time::Instant::now()));
                }
            }
            health.outbox(&status)?;
            health.stale_input(self.outbox.stale_input().await?)?;
            refusals.update(observed, self.outbox.refused_diagnoses())?;
            for (observation, rule) in self.outbox.take_quarantined() {
                observed.delegate.capture_quarantined(&observation, rule.as_ref())?;
            }
            for evidence in self.outbox.take_unusable() {
                health.unusable_evidence(&evidence.connection, evidence.problem)?;
                observed.delegate.evidence_unusable(&evidence)?;
            }
            health.archive_backlog(self.backlogs.archive.backlog().await?)?;
            health.missing_columns(self.obstacles.columns())?;
            health.unverified_columns(self.obstacles.unverified_columns())?;
            health.warehouse_sign_in(self.store, self.obstacles.sign_in())?;
            health.backlog(self.store, self.backlogs.analytical.backlog().await?, self.recovery.undelivered())?;
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                _ = tokio::time::sleep(HEALTH_REFRESH_INTERVAL) => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
