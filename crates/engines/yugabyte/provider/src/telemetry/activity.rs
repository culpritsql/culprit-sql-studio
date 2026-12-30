//! The driver owns the YSQL session used for one bounded activity frame.
use crate::approval::ReadApproval;
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, SourceShutdown,
    activity::ActivityFrame,
    query_definitions::seen::SeenStatements,
    text_query::{NoticeRead, TimedQuery},
};
use culprit_read::{LastRead, NativeFrozenCapture};
use culprit_yugabyte_knowledge::{
    family::activity_point::BackendPoint,
    reads::{
        activity::{LastAnswer, capture},
        recipes::Route,
    },
};
use std::sync::Arc;

/// Shared by all polls of one provider.
pub(crate) type LastBlockers = LastRead<LastAnswer>;

pub struct ActivityReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    approval: ReadApproval,
    last: LastBlockers,
    seen: Option<Arc<dyn SeenStatements>>,
    observed: Option<Observed>,
}

/// A poll that `capture` has verified.
struct Observed {
    context: NativeReadContext,
    generation: Option<u64>,
    /// The poll's last question cost the connection. Nothing was read after it, so the poll stays verified.
    ended: bool,
}

impl ActivityReader {
    pub(crate) fn new(
        connector: Connector,
        budget: &CollectionBudget,
        approval: ReadApproval,
        last: LastBlockers,
        seen: Option<Arc<dyn SeenStatements>>,
    ) -> Self {
        let budget = budget.intersection(&Route::Activity.declared().limit);
        let (host, port) = (connector.host.clone(), connector.port);
        let io = approval.session(connector, budget.clone());
        Self { host, port, io, budget, approval, last, seen, observed: None }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead + NoticeRead + TimedQuery> NativeFrozenCapture for ActivityReader<R> {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.observed = None;
        let poll = capture(&mut self.io, &self.host, self.port, &self.budget, self.approval.rules()).await?;
        let generation = self.io.connection_generation();
        let last = self.last.get();
        let seen = self.seen.as_deref();
        let (frame, answer) = poll.with_last_question(&mut self.io, last.as_deref(), seen, tokio::time::sleep).await?;
        self.last.set(Arc::new(answer));
        self.observed =
            Some(Observed { context: frame.context.clone(), generation, ended: self.io.connection_ended() });
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some(Observed { context, generation, ended }) = &self.observed else {
            return Ok(false);
        };
        let current = if *ended { *generation } else { self.io.connection_generation() };
        if let Some(guard) = self.approval.guard() {
            guard.verify_final(context, current)?;
        }
        Ok(*generation == current)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
mod tests;
