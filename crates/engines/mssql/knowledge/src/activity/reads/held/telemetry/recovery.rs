//! Recheck readable-secondary recovery against the acquired authority and held physical session.
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession};
use crate::{activity::profile::ActivityBinding, replication::recovery::RecoveryCapture, row::invalid_data};
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget, MAX_BLOCKING_PARTICIPANTS, NativeReadContext, request_work::NativeRequestOrigin,
    source_read::SourceReadExecutionScope, text_query::ReadBinding,
};
use std::sync::Arc;
const MAX_QUERIES: u32 = 14; // local Context3+3, actor1+1, selected AG layout/row2+2, redo1+1
const STATEMENT_TIMEOUT_MS: u32 = 1000;
const TOTAL_TIMEOUT_MS: u32 = 5000;
const MAX_TOTAL_BYTES: u32 = 256 * 1024;
const MAX_PAGE_BYTES: u32 = 64 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut value = requested.clone();
    value.max_queries = value.max_queries.min(MAX_QUERIES);
    value.max_snapshot_rows = value.max_snapshot_rows.min(MAX_BLOCKING_PARTICIPANTS);
    value.page_rows = value.page_rows.min(value.max_snapshot_rows);
    value.statement_timeout_ms = value.statement_timeout_ms.min(STATEMENT_TIMEOUT_MS);
    value.total_timeout_ms = value.total_timeout_ms.min(TOTAL_TIMEOUT_MS);
    value.total_bytes = value.total_bytes.min(MAX_TOTAL_BYTES);
    value.page_bytes = value.page_bytes.min(MAX_PAGE_BYTES).min(value.total_bytes);
    value
}

pub struct RecoveryRequest {
    pub selection: (NativeRequestOrigin, SourceReadExecutionScope),
    pub profile: Option<Arc<dyn ReadBinding>>,
}
pub struct RecoveryProof {
    context: NativeReadContext,
    generation: Option<u64>,
    profile: Option<Arc<dyn ReadBinding>>,
}

#[async_trait::async_trait]
impl HeldRequest for RecoveryRequest {
    type Frame = RecoveryCapture;
    type Proof = RecoveryProof;
    fn approved(self, approval: &ActivityBinding) -> Self {
        Self { profile: Some(approval.guard().clone()), ..self }
    }
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let answer = Box::pin(reader.read_readable_secondary_recovery(
            self.selection.0.as_origin(),
            &self.selection.1,
            self.profile.as_deref(),
        ))
        .await?;
        let proof = RecoveryProof {
            context: answer.context().clone(),
            generation: reader.connection_generation(),
            profile: self.profile.clone(),
        };
        Ok((RecoveryCapture { answer, unread_counts: reader.unread_of_record(), hidden: reader.hidden }, proof))
    }
}

#[async_trait::async_trait]
impl HeldProof for RecoveryProof {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        let proof = proof.ok_or_else(invalid_data)?;
        let current = reader.connection_generation();
        if let Some(profile) = &proof.profile {
            profile.verify_final(&proof.context, current)?;
        }
        Ok(proof.generation.is_some() && proof.generation == current)
    }
}
