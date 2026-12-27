//! Hold the PostgreSQL session until the final witness, metrics and shutdown are accounted for.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_postgres_knowledge::{
    family::activity_point::BackendPoint,
    reads::{activity::capture, recipes::Releases},
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, SourceShutdown,
    activity::ActivityFrame,
    query_definitions::seen::SeenStatements,
    text_query::{ReadBinding, TimedQuery},
};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub struct ActivityReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    profile: Option<NativeProfileGuard>,
    approved: Option<Releases>,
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
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        approved: Option<Releases>,
        seen: Option<Arc<dyn SeenStatements>>,
    ) -> Self {
        let host = connector.host.clone();
        let port = connector.port;
        let mut io = ReadSession::new(connector, budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        Self { io, host, port, budget, profile, approved, seen, observed: None }
    }
}
#[cfg(any(test, feature = "native-test-support"))]
impl<R> ActivityReader<R> {
    pub fn fixture(io: R, budget: CollectionBudget) -> Self {
        let host = "fixture.invalid".into();
        Self { io, host, port: 9, budget, profile: None, approved: None, seen: None, observed: None }
    }
    pub fn remembering(mut self, seen: Arc<dyn SeenStatements>) -> Self {
        self.seen = Some(seen);
        self
    }
}
#[async_trait::async_trait]
impl<R: NativeRead + TimedQuery> NativeFrozenCapture for ActivityReader<R> {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.observed = None;
        let binding = self.profile.as_ref().map(|guard| guard as &dyn ReadBinding);
        let poll = capture(&mut self.io, &self.host, self.port, &self.budget, binding, self.approved).await?;
        let generation = self.io.connection_generation();
        let frame = poll.with_last_question(&mut self.io, self.seen.as_deref()).await;
        self.observed =
            Some(Observed { context: frame.context.clone(), generation, ended: self.io.connection_ended() });
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some(Observed { context, generation, ended }) = &self.observed else {
            return Ok(false);
        };
        let current = if *ended { *generation } else { self.io.connection_generation() };
        if let Some(profile) = &self.profile {
            profile.verify_final(context, current)?;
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
