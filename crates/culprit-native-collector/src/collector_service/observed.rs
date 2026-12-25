//! Service health combines durable backlogs and live collection and delivery events.

use super::restore::Backlogs;
use crate::collector::{
    delivery::{columns::Obstacles, object_store::ObjectRecoveryStore, recovery::RecoveryStore as _},
    health::CollectorHealth,
    outbox::OutboxDelivery,
    service::{ArchiveOutage, LostAnswers, ServiceReporter, UnusableEvidence},
};
use culprit_collector::service::SourceNotice;
use culprit_model::{Result, error::NamedRule};
use culprit_protocol::{
    DeliveryEntry, DiagnosisRefusal, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures,
    MonitoringEnrollmentSummary, MonitoringGap,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const REMINDER: Duration = Duration::from_secs(600);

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
    fn capture_quarantined(&self, observation: &str, rule: Option<&NamedRule>) -> Result<()> {
        self.delegate.capture_quarantined(observation, rule)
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
        let (mut archive, mut lost) = (ArchiveNotice::default(), LostAnswers::default());
        let mut dropped = BTreeMap::new();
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
            if status.dropped_context != dropped {
                if !status.dropped_context.is_empty() {
                    observed.outbox_context_dropped(&status.dropped_context)?;
                }
                dropped.clone_from(&status.dropped_context);
            }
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
            for ((connection, _), refused) in self.outbox.refused_diagnoses() {
                health.refused_diagnosis(&connection, &refused.newest, refused.samples)?;
            }
            lost.tell(&self.outbox, observed)?;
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
