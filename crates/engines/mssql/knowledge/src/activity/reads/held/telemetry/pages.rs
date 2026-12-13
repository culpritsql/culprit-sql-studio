//! Every selected page family confirms the page observation on the original connection.
use super::{ActivityReader, HeldProof, HeldRequest, SqlServerSession};
use crate::activity::reads::held::page_targets::PageWaitGuard;
use crate::request_work::page_waits::{
    capture::{PagePopulation, PagePopulationRead},
    holders::{HolderLookup, HolderRead, HolderWireSize},
    writers::{WriterLookup, WriterRead, WriterWireSize},
};
use crate::row::invalid_data;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;

#[async_trait::async_trait]
impl HeldProof for PageWaitGuard {
    async fn verify<S: SqlServerSession>(proof: Option<&Self>, reader: &mut ActivityReader<S>) -> Result<bool> {
        reader.verify_page_wait_context(proof.ok_or_else(invalid_data)?).await
    }
}

pub fn population_budget(population: &PagePopulation, requested: &CollectionBudget) -> CollectionBudget {
    use crate::request_work::page_waits::budget;
    match population {
        PagePopulation::Focused { .. } => budget::focused_budget(requested),
        _ => budget::bounded_budget(requested),
    }
}

#[async_trait::async_trait]
impl HeldRequest for PagePopulation {
    type Frame = PagePopulationRead;
    type Proof = PageWaitGuard;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let (captured, check) = match self {
            PagePopulation::Database => (reader.capture_page_wait_targets().await?, None),
            PagePopulation::SharedTempdb(resource) => {
                (reader.capture_shared_tempdb_page_wait_targets(resource).await?, None)
            }
            PagePopulation::Paired { original, requests } => {
                (reader.capture_paired_page_wait_targets(original, requests).await?, None)
            }
            PagePopulation::Focused { lookup, shared } => {
                let (read, check) = reader
                    .read_page_wait_focus(lookup, shared.as_ref().map(|(resource, partition)| (resource, partition)))
                    .await?;
                (read, Some(check))
            }
        };
        captured.into_population(check)
    }
}
pub struct HolderRequest {
    pub lookup: HolderLookup,
    pub wire_size: HolderWireSize,
}

#[async_trait::async_trait]
impl HeldRequest for HolderRequest {
    type Frame = HolderRead;
    type Proof = PageWaitGuard;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let captured = reader.read_page_task_holders(&self.lookup, self.wire_size).await?;
        Ok((captured.read, captured.guard))
    }
}
pub struct WriterRequest {
    pub lookup: WriterLookup,
    pub wire_size: WriterWireSize,
}

#[async_trait::async_trait]
impl HeldRequest for WriterRequest {
    type Frame = WriterRead;
    type Proof = PageWaitGuard;
    async fn observe<S: SqlServerSession>(&self, reader: &mut ActivityReader<S>) -> Result<(Self::Frame, Self::Proof)> {
        let captured = reader.read_page_wait_writers(&self.lookup, self.wire_size).await?;
        Ok((captured.read, captured.guard))
    }
}
