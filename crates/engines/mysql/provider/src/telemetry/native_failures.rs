//! The explicit shared-instance route freezes one bounded retained buffer before delivering pages.
use crate::{
    connect::{Connector, Scope},
    native::{self, error_log, error_log::context},
    native_failures,
    read::{OwnedRead, ReadSession},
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
        io: ReadSession::new(connector, native_failures::bounded_budget(budget), Scope::Server),
        context: None,
        expected,
        limit: budget.max_snapshot_rows as usize,
    })
}

struct Reader<R: OwnedRead> {
    io: R,
    context: Option<context::Context>,
    expected: SharedResourceIdentity,
    limit: usize,
}

#[async_trait::async_trait]
impl<R: OwnedRead> NativeFrozenCapture for Reader<R> {
    type Frame = FrozenCapture;
    type Work = ClientReadMetrics;

    async fn observe(&mut self) -> Result<FrozenCapture> {
        let limit = error_log::MAX_ROWS.min(self.limit);
        let captured = native_failures::capture(&mut self.io, limit, Some(&self.expected)).await?;
        let complete_scope = !captured.observations.truncated;
        let (snapshot, context) = captured.into_parts();
        self.context = Some(context);
        Ok(FrozenCapture::ErrorLog { snapshot, complete_scope })
    }

    async fn verify(&mut self) -> Result<bool> {
        let before = self.context.as_ref().ok_or_else(native::invalid)?;
        let (after, _) = context::read(&mut self.io).await?;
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
