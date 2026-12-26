//! The driver owns the YSQL session used for one bounded activity frame.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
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
    last: LastBlockers,
    seen: Option<Arc<dyn SeenStatements>>,
    observed: Option<Observed>,
}

/// A poll that `capture` has verified.
struct Observed {
    generation: Option<u64>,
    /// The poll's last question cost the connection. Nothing was read after it, so the poll stays verified.
    ended: bool,
}

impl ActivityReader {
    pub(crate) fn new(
        connector: Connector,
        budget: &CollectionBudget,
        last: LastBlockers,
        seen: Option<Arc<dyn SeenStatements>>,
    ) -> Self {
        let budget = budget.intersection(&Route::Activity.declared().limit);
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            budget,
            last,
            seen,
            observed: None,
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead + NoticeRead + TimedQuery> NativeFrozenCapture for ActivityReader<R> {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.observed = None;
        let poll = capture(&mut self.io, &self.host, self.port, &self.budget).await?;
        let generation = self.io.connection_generation();
        let last = self.last.get();
        let (frame, answer) = poll.with_last_question(&mut self.io, last.as_deref(), self.seen.as_deref()).await?;
        self.last.set(Arc::new(answer));
        self.observed = Some(Observed { generation, ended: self.io.connection_ended() });
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let observed = self.observed.as_ref();
        Ok(observed.is_some_and(|poll| poll.ended || poll.generation == self.io.connection_generation()))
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
