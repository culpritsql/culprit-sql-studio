//! Activity approval belongs to the source actually observed, including its connection generation.
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession};
use crate::{
    activity::{
        MssqlActivityPoint,
        blocking::{BlockingLookup, BlockingRead},
        profile::ActivityBinding,
        reads::{census_scope::CensusScope, held::census},
    },
    row::invalid_data,
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget, NativeReadContext,
    activity::{ActivityFrame, MOST_SESSIONS},
};

/// Around how many sessions a follow-up about a lock wait looks. Only the chain ends up in its answer, and that comes
/// first. The others are there because one of them can get the lock in between.
const MOST_AROUND_A_CHAIN: u32 = 500;
/// The two proofs of the server take up to three each, and the poll itself asks twice: first who is there, and then for
/// the details of those that matter most.
const SESSIONS_QUERIES: u32 = 8;
/// What a poll sends at most. If somebody waits for the memory of a query, it asks at last in which queues the memory is.
pub const MAX_POLL_QUERIES: u32 = SESSIONS_QUERIES + 1;
/// The same for a follow-up about a lock wait. It asks for the load of the server before it asks who is there, and in the
/// end it looks at the one request again.
const CLOSURE_QUERIES: u32 = LOAD_QUERIES + SESSIONS_QUERIES + 1;
const LOAD_QUERIES: u32 = 1;
/// Two additional endpoint snapshots for a selected schema-lock victim.
const SCHEMA_LOCK_QUERIES: u32 = 2;
/// The texts of the chain, who took the lock, and what the locked object is called.
const CHAIN_QUERIES: u32 = crate::statement_texts::MOST_QUERIES + 2;
/// If a question that only adds to an answer runs out of time, the driver asks for the state of the session before the
/// next one.
pub(super) const AFTER_A_STOP_QUERIES: u32 = 1;
/// What a follow-up sends at most while the request still waits for a lock on rows or pages: 15, as everybody around it is
/// asked about in two statements.
pub const MAX_ROW_LOCK_QUERIES: u32 = CLOSURE_QUERIES + CHAIN_QUERIES + AFTER_A_STOP_QUERIES;
/// What it sends at most if the request is gone: 14. The poll had named the chain, so its questions are still asked.
pub const MAX_ENDED_WAIT_QUERIES: u32 = LOAD_QUERIES + SESSIONS_QUERIES + CHAIN_QUERIES + AFTER_A_STOP_QUERIES;
/// The most of any follow-up is 17, with the two lists of schema locks.
pub const MAX_BLOCKING_READER_QUERIES: u32 = MAX_ROW_LOCK_QUERIES + SCHEMA_LOCK_QUERIES;

pub fn census_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut bounded = requested.clone();
    bounded.max_snapshot_rows = bounded.max_snapshot_rows.min(MOST_SESSIONS);
    bounded.page_rows = bounded.page_rows.min(MOST_SESSIONS);
    bounded.max_queries = bounded.max_queries.min(MAX_POLL_QUERIES);
    bounded.statement_timeout_ms = bounded.statement_timeout_ms.min(1_000);
    bounded.total_timeout_ms = bounded.total_timeout_ms.min(15_000);
    bounded
}
pub fn blocking_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = census_budget(requested);
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MOST_AROUND_A_CHAIN);
    budget.page_rows = budget.page_rows.min(MOST_AROUND_A_CHAIN);
    budget.max_queries = requested.max_queries.min(MAX_BLOCKING_READER_QUERIES);
    budget
}

/// Every session of the database or of the instance that the request names.
pub struct Census {
    pub scope: CensusScope,
    pub profile: Option<ActivityBinding>,
}
pub struct BlockingRequest {
    pub lookup: BlockingLookup,
    pub profile: Option<ActivityBinding>,
}

pub struct ActivityProof {
    original: NativeReadContext,
    profile: Option<ActivityBinding>,
}

#[async_trait::async_trait]
impl HeldRequest for Census {
    type Frame = ActivityFrame<MssqlActivityPoint>;
    type Proof = ActivityProof;
    fn approved(self, approval: &ActivityBinding) -> Self {
        Self { profile: Some(approval.clone()), ..self }
    }
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        reader.select_census_scope(self.scope.clone());
        let frame = census::capture(reader, self.profile.as_ref()).await?;
        let proof = ActivityProof { original: frame.context.clone(), profile: self.profile.clone() };
        Ok((frame, proof))
    }
}

#[async_trait::async_trait]
impl HeldRequest for BlockingRequest {
    type Frame = BlockingRead;
    type Proof = ActivityProof;
    fn approved(self, approval: &ActivityBinding) -> Self {
        Self { profile: Some(approval.clone()), ..self }
    }
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let read = reader.capture_focused_blocking_with_profile(&self.lookup, self.profile.as_ref()).await?;
        let proof = ActivityProof { original: read.frame.context.clone(), profile: self.profile.clone() };
        Ok((read, proof))
    }
}

#[async_trait::async_trait]
impl HeldProof for ActivityProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        if let Some(profile) = &proof.profile {
            profile.guard().verify_final(&proof.original, reader.connection_generation())?;
        }
        Ok(true)
    }
}
