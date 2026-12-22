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

pub(super) struct ObservedReporter<'a> {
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

    pub async fn refresh(&self, health: &CollectorHealth, cancellation: &CancellationToken) -> Result<()> {
        while !cancellation.is_cancelled() {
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
