//! Hold the PostgreSQL session until the final witness, metrics and shutdown are accounted for.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_postgres_knowledge::{family::activity_point::BackendPoint, reads::activity::capture};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, NativeReadContext, SourceShutdown, activity::ActivityFrame, text_query::ReadBinding,
};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};

pub struct ActivityReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    budget: CollectionBudget,
    profile: Option<NativeProfileGuard>,
    required_major: Option<u32>,
    observed: Option<(NativeReadContext, Option<u64>)>,
}
impl ActivityReader {
    pub(crate) fn new(
        connector: Connector,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        required_major: Option<u32>,
    ) -> Self {
        let host = connector.host.clone();
        let port = connector.port;
        let mut io = ReadSession::new(connector, budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        Self { io, host, port, budget, profile, required_major, observed: None }
    }
}
#[cfg(any(test, feature = "native-test-support"))]
impl<R> ActivityReader<R> {
    pub fn fixture(io: R, budget: CollectionBudget) -> Self {
        Self {
            io,
            host: "fixture.invalid".into(),
            port: 9,
            budget,
            profile: None,
            required_major: None,
            observed: None,
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ActivityReader<R> {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.observed = None;
        let binding = self.profile.as_ref().map(|guard| guard as &dyn ReadBinding);
        let frame = capture(&mut self.io, &self.host, self.port, &self.budget, binding, self.required_major).await?;
        self.observed = Some((frame.context.clone(), self.io.connection_generation()));
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some((context, generation)) = &self.observed else {
            return Ok(false);
        };
        if let Some(profile) = &self.profile {
            profile.verify_final(context, self.io.connection_generation())?;
        }
        Ok(*generation == self.io.connection_generation())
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
