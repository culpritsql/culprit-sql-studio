//! A selected native question keeps its connection and final witness through paging and shutdown.
use crate::{
    native::{
        activity::blocking::capture as blocking, readable_secondary_recovery::acquire as recovery,
        transaction_metadata as transaction,
    },
    read::{NativeRead, ReadSession},
};
use culprit_model::{ActivityKey, GrammarProfile, NativeIdentity, Result};
use culprit_pgwire_host::Connector;
use culprit_postgres_knowledge::{
    backend_activity::BlockingRead, secondary_recovery::RecoveryRead, transaction_metadata::TransactionRead,
};
use culprit_protocol::{
    CollectionBudget, LocalResourceReadScope, NativeReadContext, SourceShutdown, activity::ActivityWaitClass,
    request_work::NativeRequestOrigin,
};
use culprit_read::{ClientReadMetrics, NativeFrozenCapture, NativeProfileGuard};

pub struct BlockingRequest {
    pub origin: NativeRequestOrigin,
    pub original_database_oid: Option<String>,
}
pub struct RecoveryRequest {
    pub origin: NativeRequestOrigin,
    pub execution: LocalResourceReadScope,
}
pub struct TransactionRequest {
    pub execution: LocalResourceReadScope,
    pub key: ActivityKey,
    pub statement: NativeIdentity,
    pub continuation: Option<(String, ActivityWaitClass)>,
}

pub struct ReadEndpoint {
    host: String,
    port: u16,
    grammar: &'static GrammarProfile,
    budget: CollectionBudget,
    profile: Option<NativeProfileGuard>,
    required_major: Result<Option<u32>>,
}

#[async_trait::async_trait]
pub trait FocusedQuestion: Send + Sync {
    type Frame: Send;
    async fn read<R: NativeRead>(&self, io: &mut R, endpoint: &ReadEndpoint) -> Result<Self::Frame>;
    fn context(frame: &Self::Frame) -> &NativeReadContext;
    fn verifies(
        &self,
        endpoint: &ReadEndpoint,
        context: &NativeReadContext,
        captured: Option<u64>,
        current: Option<u64>,
    ) -> Result<bool>;
}

impl ReadEndpoint {
    fn verify_profile(&self, context: &NativeReadContext, generation: Option<u64>) -> Result<()> {
        if let Some(guard) = &self.profile {
            guard.verify_final(context, generation)?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl FocusedQuestion for BlockingRequest {
    type Frame = BlockingRead;
    async fn read<R: NativeRead>(&self, io: &mut R, endpoint: &ReadEndpoint) -> Result<BlockingRead> {
        let selection = blocking::BlockingSelection {
            origin: self.origin.as_origin(),
            original_database_oid: self.original_database_oid.as_deref(),
            budget: &endpoint.budget,
            grammar: endpoint.grammar,
        };
        blocking::capture(
            io,
            &endpoint.host,
            endpoint.port,
            selection,
            endpoint.profile.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding),
            endpoint.required_major.clone(),
        )
        .await
    }
    fn context(frame: &BlockingRead) -> &NativeReadContext {
        &frame.frame.context
    }
    fn verifies(
        &self,
        endpoint: &ReadEndpoint,
        context: &NativeReadContext,
        _: Option<u64>,
        current: Option<u64>,
    ) -> Result<bool> {
        endpoint.verify_profile(context, current)?;
        Ok(true)
    }
}
#[async_trait::async_trait]
impl FocusedQuestion for RecoveryRequest {
    type Frame = RecoveryRead;
    async fn read<R: NativeRead>(&self, io: &mut R, endpoint: &ReadEndpoint) -> Result<RecoveryRead> {
        let selection = recovery::RecoverySelection {
            execution: &self.execution,
            original: self.origin.as_origin(),
            budget: &endpoint.budget,
        };
        recovery::capture(
            io,
            &endpoint.host,
            endpoint.port,
            selection,
            endpoint.profile.as_ref().map(|guard| guard as &dyn culprit_protocol::text_query::ReadBinding),
            endpoint.required_major.clone(),
        )
        .await
    }
    fn context(frame: &RecoveryRead) -> &NativeReadContext {
        &frame.context
    }
    fn verifies(
        &self,
        endpoint: &ReadEndpoint,
        context: &NativeReadContext,
        captured: Option<u64>,
        current: Option<u64>,
    ) -> Result<bool> {
        endpoint.verify_profile(context, current)?;
        Ok(captured.is_some() && captured == current)
    }
}
#[async_trait::async_trait]
impl FocusedQuestion for TransactionRequest {
    type Frame = TransactionRead;
    async fn read<R: NativeRead>(&self, io: &mut R, endpoint: &ReadEndpoint) -> Result<TransactionRead> {
        let selection = transaction::TransactionSelection {
            execution: &self.execution,
            key: &self.key,
            statement: &self.statement,
            continuation: self.continuation.as_ref().map(|(at, class)| (at.as_str(), *class)),
        };
        transaction::capture(io, &endpoint.host, endpoint.port, selection, &endpoint.budget, endpoint.grammar).await
    }
    fn context(frame: &TransactionRead) -> &NativeReadContext {
        &frame.context
    }
    fn verifies(
        &self,
        _: &ReadEndpoint,
        _: &NativeReadContext,
        captured: Option<u64>,
        current: Option<u64>,
    ) -> Result<bool> {
        Ok(captured.is_some() && captured == current)
    }
}

pub struct FocusedReader<Q, R = ReadSession> {
    question: Q,
    io: R,
    endpoint: ReadEndpoint,
    observed: Option<(NativeReadContext, Option<u64>)>,
}
impl<Q> FocusedReader<Q> {
    pub(crate) fn new(
        connector: Connector,
        question: Q,
        budget: CollectionBudget,
        profile: Option<NativeProfileGuard>,
        required_major: Result<Option<u32>>,
    ) -> Self {
        let mut io = ReadSession::new(connector.clone(), budget.clone());
        if let Some(guard) = &profile {
            io = io.with_profile(guard.clone());
        }
        let grammar = connector.owner().grammar();
        Self {
            question,
            io,
            endpoint: ReadEndpoint {
                host: connector.host,
                port: connector.port,
                grammar,
                budget,
                profile,
                required_major,
            },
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
        required_major: Result<Option<u32>>,
    ) -> Self {
        Self {
            question,
            io,
            endpoint: ReadEndpoint {
                host: "fixture.invalid".into(),
                port: 9,
                grammar: crate::native_owner().grammar(),
                budget,
                profile,
                required_major,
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
        let frame = self.question.read(&mut self.io, &self.endpoint).await?;
        self.observed = Some((Q::context(&frame).clone(), self.io.connection_generation()));
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        let Some((context, generation)) = &self.observed else {
            return Ok(false);
        };
        self.question.verifies(&self.endpoint, context, *generation, self.io.connection_generation())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
