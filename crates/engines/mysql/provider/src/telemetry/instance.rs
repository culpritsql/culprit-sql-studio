//! One driver binds and settles every shared-instance observation.
use super::{Connector, FrozenReader, ReadSession, Scope};
use crate::read::OwnedRead;
use culprit_model::{Result, SharedResourceIdentity};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture,
    reads::{InstanceRead, InstanceVisitor, capture::instance::InstanceQuery},
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub(super) fn source(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    read: InstanceRead,
    requested: &CollectionBudget,
) -> FrozenReader {
    read.visit(Open { connector, expected, budget: read.declared().bounded(requested) })
}
struct Open {
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    budget: CollectionBudget,
}
impl InstanceVisitor for Open {
    type Output = FrozenReader;
    fn read<C: InstanceQuery>(self) -> FrozenReader {
        let Self { connector, expected, budget } = self;
        let limit = C::row_limit(&budget);
        let io = ReadSession::new(connector, budget, Scope::Server);
        Box::new(InstanceReader::<_, C> { io, context: None, expected, limit })
    }
}
struct InstanceReader<R, C: InstanceQuery> {
    io: R,
    context: Option<C::Context>,
    expected: SharedResourceIdentity,
    limit: usize,
}
#[async_trait::async_trait]
impl<R: OwnedRead, C: InstanceQuery> NativeFrozenCapture for InstanceReader<R, C> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<FrozenCapture> {
        self.context = None;
        let (frame, context) = C::observe(&mut self.io, &self.expected, self.limit).await?;
        self.context = Some(context);
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(crate::native::invalid)?;
        C::verify(&mut self.io, before).await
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
mod galera;
#[cfg(test)]
mod group_replication;
#[cfg(test)]
mod native_failures;
#[cfg(test)]
mod session_memory;
#[cfg(test)]
mod thread_pool;
