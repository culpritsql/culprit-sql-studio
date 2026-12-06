//! An explicit bounded capture. The same native owner is reusable by a buffered consumer; scans are not widened.
use crate::connect::Connector;
use crate::{
    connect::Scope,
    native::{self, group_replication as group},
    read::{OwnedRead, ReadSession},
};
use culprit_core::telemetry::ReadWorkMetrics;
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity};
use culprit_mysql_knowledge::frozen_capture::{FrozenCapture, InstanceCapture};
use culprit_mysql_knowledge::group_replication::MYSQL_GROUP_MAX_MEMBERS;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub(crate) fn budget() -> CollectionBudget {
    use culprit_mysql_knowledge::reads::{DeclaredRead, GroupReplication};
    (GroupReplication::READ.budget)()
}
pub(crate) fn bounded_budget(request: &CollectionBudget) -> CollectionBudget {
    request.intersection(&budget())
}
pub(crate) fn source(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    budget: &CollectionBudget,
) -> crate::telemetry::FrozenReader {
    Box::new(Reader {
        io: ReadSession::new(connector, bounded_budget(budget), Scope::Server),
        context: None,
        until: None,
        expected,
        limit: MYSQL_GROUP_MAX_MEMBERS.min(budget.max_snapshot_rows as usize / 2),
    })
}
struct Reader<R: OwnedRead> {
    io: R,
    context: Option<group::Context>,
    until: Option<String>,
    expected: SharedResourceIdentity,
    limit: usize,
}
#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ReadWorkMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let (context, from) = group::context(&mut self.io).await?;
        if self.expected != context.instance.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        let observed = group::read(&mut self.io, &context, self.limit).await?;
        let (after, until) = group::context(&mut self.io).await?;
        if !context.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let owner = InstanceCapture {
            member: context.instance.resource.clone(),
            process_epoch: native::local_context::process_epoch(context.instance.started_second),
            observed_from: from,
            observed_until: until.clone(),
        };
        let metadata = context.metadata.clone();
        self.context = Some(context);
        self.until = Some(until);
        Ok(FrozenCapture::GroupReplication { owner, metadata, points: observed.rows, coverage: observed.coverage })
    }
    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(native::invalid)?;
        let (after, at) = group::context(&mut self.io).await?;
        let until = self.until.as_ref().ok_or_else(native::invalid)?;
        Ok(before.same_source(&after) && ObservationBounds::new(until, &at).is_some())
    }
    fn query_count(&self) -> u32 {
        self.io.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.io.read_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
