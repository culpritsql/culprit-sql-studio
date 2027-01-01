//! Bind the selected database query to one native session and settle it with the same driver.
use super::{Connector, FrozenReader, ReadSession, Scope};
use crate::read::OwnedRead;
use culprit_model::Result;
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, reads::capture::database::DatabaseQuery};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub(super) fn source<Q: DatabaseQuery>(
    connector: Arc<Connector>,
    query: Q,
    requested: &CollectionBudget,
) -> FrozenReader {
    let budget = (Q::RECIPE.limit)(requested);
    Box::new(Reader {
        io: ReadSession::new(connector.clone(), budget.clone(), Scope::Server),
        connector,
        context: None,
        query,
        budget,
    })
}
struct Reader<R, Q: DatabaseQuery> {
    io: R,
    connector: Arc<Connector>,
    query: Q,
    context: Option<Q::Context>,
    budget: CollectionBudget,
}
#[async_trait::async_trait]
impl<R: OwnedRead, Q: DatabaseQuery> NativeFrozenCapture for Reader<R, Q> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.context = None;
        let (frame, context) = self.query.observe(&mut self.io, self.connector.as_ref(), &self.budget).await?;
        self.context = Some(context);
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(crate::native::invalid)?;
        self.query.verify(&mut self.io, self.connector.as_ref(), before).await
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.read_metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod jobs;
#[cfg(test)]
mod runtime_distributions;
