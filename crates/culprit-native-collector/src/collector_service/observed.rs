//! Service health combines durable backlogs and live collection and delivery events.

use super::restore::Journals;
use crate::collector::{
    delivery::journal::DeliveryHealthReader, health::CollectorHealth, outbox::OutboxDelivery, service::ServiceReporter,
};
use culprit_collector::service::SourceNotice;
use culprit_model::Result;
use culprit_protocol::{
    DeliveryEntry, FleetCollectionEvent, FleetScheduleRetry, HeldCaptures, MonitoringEnrollmentSummary,
};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const FULL_REMINDER: Duration = Duration::from_secs(600);

pub struct ObservedReporter<'a> {
    pub health: &'a CollectorHealth,
    pub delegate: &'a dyn ServiceReporter,
}
impl ServiceReporter for ObservedReporter<'_> {
    fn restored_retry(&self, retry: FleetScheduleRetry<'_>) -> Result<()> {
        self.health.restored_retry(retry)?;
        self.delegate.restored_retry(retry)
    }
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        self.delegate.enrollment(summary)
    }
    fn synthesis(&self, turn: &crate::collector::synthesis::SynthesisTurn) -> Result<()> {
        self.delegate.synthesis(turn)
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        if let SourceNotice::Wait(wait) = notice {
            self.health.group_wait(wait)?;
        }
        self.delegate.source_notice(notice)
    }
    fn outbox_full(&self, error: &culprit_model::error::Error, held: HeldCaptures) -> Result<()> {
        self.delegate.outbox_full(error, held)
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        self.delegate.outbox_unconfirmed(captures)
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.health.collection(event)?;
        self.delegate.collection(event)
    }
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        self.health.delivery(&result)?;
        self.delegate.delivery(previous, result)
    }
}

pub(super) struct HealthSources {
    outbox: OutboxDelivery,
    archive: DeliveryHealthReader,
    analytical: DeliveryHealthReader,
}

impl HealthSources {
    pub fn new(outbox: OutboxDelivery, journals: &Journals) -> Self {
        Self { outbox, archive: journals.archive.health_reader(), analytical: journals.analytical.health_reader() }
    }

    pub async fn refresh(&self, observed: &ObservedReporter<'_>, cancellation: &CancellationToken) -> Result<()> {
        let health = observed.health;
        let (mut reported, mut unconfirmed) = (None::<(_, tokio::time::Instant)>, 0);
        while !cancellation.is_cancelled() {
            let status = self.outbox.status(1, None).await?;
            if status.unconfirmed_sources > 0 && status.unconfirmed_sources != unconfirmed {
                observed.outbox_unconfirmed(status.unconfirmed_sources)?;
            }
            unconfirmed = status.unconfirmed_sources;
            if let Some(error) = self.outbox.refusal() {
                let state = (error.detail.clone(), status.held());
                // A queue near its limit is refused and freed many times a minute, which is still one message.
                if reported.as_ref().is_none_or(|(last, at)| *last != state || at.elapsed() >= FULL_REMINDER) {
                    observed.outbox_full(&error, state.1)?;
                    reported = Some((state, tokio::time::Instant::now()));
                }
            }
            health.outbox(&status)?;
            health.stale_input(self.outbox.stale_input().await?)?;
            health.archive_backlog(self.archive.backlog().await?)?;
            health.backlog(self.analytical.backlog().await?)?;
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                _ = tokio::time::sleep(HEALTH_REFRESH_INTERVAL) => {}
            }
        }
        Ok(())
    }
}
