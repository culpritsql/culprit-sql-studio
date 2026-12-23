//! Service health combines durable backlogs and live collection and delivery events.

use super::restore::Journals;
use crate::collector::{
    delivery::journal::DeliveryHealthReader, health::CollectorHealth, outbox::OutboxDelivery, service::ServiceReporter,
};
use culprit_model::Result;
use culprit_protocol::{DeliveryEntry, FleetCollectionEvent, FleetScheduleRetry, MonitoringEnrollmentSummary};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const HEALTH_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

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
    fn source_paused(&self, error: &culprit_model::error::Error) -> Result<()> {
        self.health.source_refused(error)?;
        self.delegate.source_paused(error)
    }
    fn outbox_full(&self, error: &culprit_model::error::Error) -> Result<()> {
        self.delegate.outbox_full(error)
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
        let mut reported = None;
        while !cancellation.is_cancelled() {
            // Once per limit: a queue that stays full for an hour is one message, not one for each refused write.
            let refusal = self.outbox.refusal();
            let limit = refusal.as_ref().and_then(|error| error.detail.clone());
            if let Some(error) = refusal.filter(|_| limit != reported) {
                observed.outbox_full(&error)?;
            }
            reported = limit;
            health.outbox(&self.outbox.status(1, None).await?)?;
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
