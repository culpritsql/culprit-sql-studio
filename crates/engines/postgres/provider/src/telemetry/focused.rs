//! A selected native question keeps its connection and final witness through paging and shutdown.
use crate::read::{NativeRead, ReadSession};
use culprit_model::Result;
use culprit_pgwire_host::Connector;
use culprit_postgres_knowledge::reads::{
    focused::{FocusedQuestion, ReadEndpoint},
    recipes::Releases,
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown, text_query::ReadBinding};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};

pub struct FocusedReader<Q, R = ReadSession> {
    question: Q,
    io: R,
    profile: Option<NativeProfileGuard>,
    endpoint: ReadEndpoint,
    observed: Option<(NativeReadContext, Option<u64>)>,
}
impl<Q> FocusedReader<Q> {
    pub(crate) fn new(
        connector: Connector,
        question: Q,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        approved: Result<Option<Releases>>,
    ) -> Self {
        let mut io = ReadSession::new(connector.clone(), budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        let grammar = connector.owner().grammar();
        Self {
            question,
            io,
            profile,
            endpoint: ReadEndpoint { host: connector.host, port: connector.port, grammar, budget, approved },
            observed: None,
        }
    }
}
#[cfg(any(test, feature = "native-test-support"))]
impl<Q, R> FocusedReader<Q, R> {
    pub fn from_fixture(
        io: R,
        question: Q,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        approved: Result<Option<Releases>>,
    ) -> Self {
        Self {
            question,
            io,
            profile,
            endpoint: ReadEndpoint {
                host: "fixture.invalid".into(),
                port: 9,
                grammar: crate::DRIVER.owner().grammar(),
                budget,
                approved,
            },
            observed: None,
        }
    }
}
#[async_trait::async_trait]
impl<Q: FocusedQuestion, R: NativeRead> NativeFrozenCapture for FocusedReader<Q, R> {
    type Frame = Q::Frame;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Q::Frame> {
        self.observed = None;
        let binding = self.profile.as_ref().map(|guard| guard as &dyn ReadBinding);
        let frame = self.question.read(&mut self.io, &self.endpoint, binding).await?;
        self.observed = Some((Q::context(&frame).clone(), self.io.connection_generation()));
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some((context, generation)) = &self.observed else {
            return Ok(false);
        };
        if self.io.connection_ended() {
            // An answer came although the last query cost the connection, so the question had checked its server before.
            if let Some(guard) = &self.profile {
                guard.ensure_active()?;
            }
            return Ok(!Q::REQUIRE_GENERATION);
        }
        let current = self.io.connection_generation();
        if let Some(guard) = &self.profile {
            guard.verify_final(context, current)?;
        }
        Ok((!Q::REQUIRE_GENERATION || generation.is_some()) && *generation == current)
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
