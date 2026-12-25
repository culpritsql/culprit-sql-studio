//! One driver binds and settles every shared-instance observation.
use super::{Connector, FrozenReader, ReadSession, Scope};
use crate::read::OwnedRead;
use culprit_model::{Result, SharedResourceIdentity};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture,
    reads::capture::{
        galera::Galera,
        group_replication::GroupReplication,
        instance::{InstanceQuery, NativeFailures, SessionMemory},
        thread_pool::ThreadPool,
    },
    resource_discovery::InstanceRead,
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
) -> Result<FrozenReader> {
    match read {
        InstanceRead::NativeFailures => open::<NativeFailures>(connector, expected, requested),
        InstanceRead::SessionMemory => open::<SessionMemory>(connector, expected, requested),
        InstanceRead::GroupReplication => open::<GroupReplication>(connector, expected, requested),
        InstanceRead::Galera => open::<Galera>(connector, expected, requested),
        InstanceRead::ThreadPool => open::<ThreadPool>(connector, expected, requested),
    }
}
fn open<C: InstanceQuery>(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    requested: &CollectionBudget,
) -> Result<FrozenReader> {
    C::validate(&expected)?;
    let budget = C::budget(requested);
    let limit = C::row_limit(&budget);
    Ok(Box::new(InstanceReader::<_, C> {
        io: ReadSession::new(connector, budget, Scope::Server),
        context: None,
        expected,
        limit,
    }))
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
