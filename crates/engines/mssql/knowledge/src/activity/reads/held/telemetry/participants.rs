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
use culprit_protocol::{CollectionBudget, NativeReadContext, activity::ActivityFrame};

const MAX_BASELINE_ROWS: u32 = 500;
pub const MAX_BASELINE_READER_QUERIES: u32 = 7;
/// Two local authority checks, activity and current statements, one participant recheck,
/// two additional endpoint snapshots for a selected schema-lock victim, and the texts of what the poll had seen. The
/// texts are read twice if somebody begins to change a procedure in between. The last two ask who took the lock and what
/// the locked object is called.
const MAX_BLOCKING_READER_QUERIES: u32 = 15;

pub fn census_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut bounded = requested.clone();
    bounded.max_snapshot_rows = bounded.max_snapshot_rows.min(MAX_BASELINE_ROWS);
    bounded.page_rows = bounded.page_rows.min(MAX_BASELINE_ROWS);
    bounded.max_queries = bounded.max_queries.min(MAX_BASELINE_READER_QUERIES);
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
