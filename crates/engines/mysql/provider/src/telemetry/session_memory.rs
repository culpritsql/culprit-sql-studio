//! One explicit shared-instance capture, frozen before any warehouse page is delivered.
use crate::{
    connect::{Connector, Scope},
    native::{self, session_memory as native_memory},
    read::{OwnedRead, ReadSession},
    session_memory,
};
use culprit_model::{Result, SharedResourceIdentity};
use culprit_mysql_knowledge::frozen_capture::FrozenCapture;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture};
use std::sync::Arc;

pub(super) fn source(
    connector: Arc<Connector>,
    expected: SharedResourceIdentity,
    budget: &CollectionBudget,
) -> super::FrozenReader {
    Box::new(Reader {
        io: ReadSession::new(connector, session_memory::bounded_budget(budget), Scope::Server),
        context: None,
        expected,
        limit: budget.max_snapshot_rows as usize,
    })
}

struct Reader<R: OwnedRead> {
    io: R,
    context: Option<native_memory::Context>,
    expected: SharedResourceIdentity,
    limit: usize,
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let limit = native_memory::MAX_ROWS.min(self.limit);
        let captured = session_memory::capture(&mut self.io, limit, Some(&self.expected)).await?;
        let coverage = captured.source_coverage();
        self.context = Some(captured.context);
        Ok(FrozenCapture::SessionMemory { snapshot: captured.snapshot, coverage })
    }

    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(native::invalid)?;
        let (after, _) = native_memory::context(&mut self.io).await?;
        Ok(before == &after)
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
