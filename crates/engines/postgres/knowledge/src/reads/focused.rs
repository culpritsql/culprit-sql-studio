//! Each native question selects its own evidence and final identity witness.
use super::native::{
    activity::blocking::capture as blocking, readable_secondary_recovery::acquire as recovery, subscription_writers,
    transaction_metadata as transaction,
};
use crate::{
    backend_activity::BlockingRead,
    secondary_recovery::RecoveryRead,
    subscription_writers::{StoppedSubscription, SubscriptionWritersRead},
    transaction_metadata::TransactionRead,
};
use culprit_model::releases::Releases;
use culprit_model::{ActivityKey, GrammarProfile, NativeIdentity, Result};
use culprit_protocol::{
    CollectionBudget, LocalResourceReadScope, NativeReadContext,
    activity::ActivityWaitClass,
    request_work::NativeRequestOrigin,
    text_query::{MeteredQuery, ReadBinding},
};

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
/// Who else writes to the tables of this subscription.
pub struct SubscriptionRequest {
    pub execution: LocalResourceReadScope,
    pub subscription: StoppedSubscription,
}

pub struct ReadEndpoint {
    pub host: String,
    pub port: u16,
    pub grammar: &'static GrammarProfile,
    pub budget: CollectionBudget,
    pub approved: Result<Option<Releases>>,
}

#[async_trait::async_trait]
pub trait FocusedQuestion: Send + Sync {
    type Frame: Send;
    /// Whether the answer needs its connection until the end. Without that, a question may lose it with a query that only
    /// adds to an answer that it has checked already.
    const REQUIRE_GENERATION: bool;
    async fn read<R: MeteredQuery>(
        &self,
        io: &mut R,
        endpoint: &ReadEndpoint,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<Self::Frame>;
    fn context(frame: &Self::Frame) -> &NativeReadContext;
}

#[async_trait::async_trait]
impl FocusedQuestion for BlockingRequest {
    type Frame = BlockingRead;
    const REQUIRE_GENERATION: bool = false;
    async fn read<R: MeteredQuery>(
        &self,
        io: &mut R,
        endpoint: &ReadEndpoint,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<BlockingRead> {
        let selection = blocking::BlockingSelection {
            origin: self.origin.as_origin(),
            original_database_oid: self.original_database_oid.as_deref(),
            budget: &endpoint.budget,
            grammar: endpoint.grammar,
        };
        blocking::capture(io, &endpoint.host, endpoint.port, selection, profile, endpoint.approved.clone()).await
    }
    fn context(frame: &BlockingRead) -> &NativeReadContext {
        &frame.frame.context
    }
}
#[async_trait::async_trait]
impl FocusedQuestion for RecoveryRequest {
    type Frame = RecoveryRead;
    const REQUIRE_GENERATION: bool = true;
    async fn read<R: MeteredQuery>(
        &self,
        io: &mut R,
        endpoint: &ReadEndpoint,
        profile: Option<&dyn ReadBinding>,
    ) -> Result<RecoveryRead> {
        let selection = recovery::RecoverySelection {
            execution: &self.execution,
            original: self.origin.as_origin(),
            budget: &endpoint.budget,
        };
        recovery::capture(io, &endpoint.host, endpoint.port, selection, profile, endpoint.approved.clone()).await
    }
    fn context(frame: &RecoveryRead) -> &NativeReadContext {
        &frame.context
    }
}
#[async_trait::async_trait]
impl FocusedQuestion for TransactionRequest {
    type Frame = TransactionRead;
    const REQUIRE_GENERATION: bool = true;
    async fn read<R: MeteredQuery>(
        &self,
        io: &mut R,
        endpoint: &ReadEndpoint,
        _profile: Option<&dyn ReadBinding>,
    ) -> Result<TransactionRead> {
        let selection = transaction::TransactionSelection {
            execution: &self.execution,
            key: &self.key,
            statement: &self.statement,
            continuation: self.continuation.as_ref().map(|(at, class)| (at.as_str(), *class)),
        };
        transaction::capture(io, selection, endpoint).await
    }
    fn context(frame: &TransactionRead) -> &NativeReadContext {
        &frame.context
    }
}
#[async_trait::async_trait]
impl FocusedQuestion for SubscriptionRequest {
    type Frame = SubscriptionWritersRead;
    const REQUIRE_GENERATION: bool = true;
    async fn read<R: MeteredQuery>(
        &self,
        io: &mut R,
        endpoint: &ReadEndpoint,
        _profile: Option<&dyn ReadBinding>,
    ) -> Result<SubscriptionWritersRead> {
        let selection = subscription_writers::SubscriptionSelection {
            execution: &self.execution,
            subscription: &self.subscription,
        };
        subscription_writers::capture(io, selection, endpoint).await
    }
    fn context(frame: &SubscriptionWritersRead) -> &NativeReadContext {
        &frame.context
    }
}
