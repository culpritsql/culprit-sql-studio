//! Activity approval belongs to the source actually observed, including its connection generation.
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession};
use crate::{
    activity::{
        MssqlActivityPoint,
        blocking::{BlockingLookup, BlockingRead},
        profile::ActivityBinding,
        reads::{census_scope::CensusScope, held::census, optional_parts::OptionalPart},
    },
    row::invalid_data,
};
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, NativeReadContext, activity::ActivityFrame};

const MAX_BASELINE_ROWS: u32 = 500;
pub const MAX_BASELINE_READER_QUERIES: u32 = 7;
/// A server that refuses the statement of a poll for one of its optional parts has run nothing of it, and is asked again
/// without that part.
pub const MAX_POLL_QUERIES: u32 = MAX_BASELINE_READER_QUERIES + OptionalPart::ALL.len() as u32;
/// Two local authority checks, the activity, and one participant recheck.
const CLOSURE_QUERIES: u32 = 8;
/// Two additional endpoint snapshots for a selected schema-lock victim.
const SCHEMA_LOCK_QUERIES: u32 = 2;
/// The texts of the chain, which are read twice if somebody begins to change a procedure in between, who took the lock,
/// and what the locked object is called.
const CHAIN_QUERIES: u32 = 4;
/// If one of them runs out of time, the driver asks for the state of the session before the next one.
const AFTER_A_STOP_QUERIES: u32 = 1;
/// What a follow-up sends at most while the request still waits for a lock on rows or pages.
pub const MAX_ROW_LOCK_QUERIES: u32 = CLOSURE_QUERIES + CHAIN_QUERIES + AFTER_A_STOP_QUERIES;
/// What it sends at most if the request is gone. The poll had named the chain, so its questions are still asked.
pub const MAX_ENDED_WAIT_QUERIES: u32 = MAX_BASELINE_READER_QUERIES + CHAIN_QUERIES + AFTER_A_STOP_QUERIES;
pub const MAX_BLOCKING_READER_QUERIES: u32 = MAX_ROW_LOCK_QUERIES + SCHEMA_LOCK_QUERIES;

pub fn census_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut bounded = requested.clone();
    bounded.max_snapshot_rows = bounded.max_snapshot_rows.min(MAX_BASELINE_ROWS);
    bounded.page_rows = bounded.page_rows.min(MAX_BASELINE_ROWS);
    bounded.max_queries = bounded.max_queries.min(MAX_POLL_QUERIES);
    bounded.statement_timeout_ms = bounded.statement_timeout_ms.min(1_000);
    bounded.total_timeout_ms = bounded.total_timeout_ms.min(15_000);
    bounded
}
pub fn blocking_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = census_budget(requested);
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
