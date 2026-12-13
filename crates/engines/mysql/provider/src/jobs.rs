//! One optional event catalog acquisition feeds scans and the existing retained Jobs owner.
use crate::{
    connect::{Connector, Scope},
    native::{self, scheduled_events as events},
    read::{OwnedRead, ReadSession},
};
use culprit_model::Result;
use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use std::sync::Arc;

pub(crate) use culprit_mysql_knowledge::jobs::event_budget as bounded_budget;
struct Reader<R = ReadSession> {
    io: R,
    connector: Arc<Connector>,
    context: Option<(events::Context, String)>,
    budget: CollectionBudget,
}

pub(crate) fn source(connector: Arc<Connector>, budget: &CollectionBudget) -> crate::telemetry::FrozenReader {
    let io = ReadSession::new(connector.clone(), budget.clone(), Scope::Server);
    Box::new(Reader { io, connector, context: None, budget: budget.clone() })
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let captured = events::capture(&mut self.io, self.connector.target(), &self.budget).await?;
        self.context = Some((captured.context, captured.snapshot.context.observed_until.clone()));
        Ok(FrozenCapture::ScheduledEvents(Box::new(captured.snapshot)))
    }

    async fn verify(&mut self) -> Result<bool> {
        let (before, until) = self.context.as_ref().ok_or_else(native::invalid)?;
        let after = events::Context::read(&mut self.io, self.connector.target()).await?;
        Ok(before.verifies(&after, until))
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
