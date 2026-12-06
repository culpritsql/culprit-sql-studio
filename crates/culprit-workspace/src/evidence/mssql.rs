//! A companion read is selected from the verified primary capture before opening any companion artifacts.
use super::Analysis;
use culprit_core::{
    Result, engine_ids,
    facts::{EngineFact, MssqlFact},
    telemetry::{
        CollectionDescription, DeliveryProblem, MssqlDataset, SnapshotDataset, SourceObservation, SourcePartition,
    },
};
use culprit_evidence::analytical::evidence::EvidenceFamily;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedBaseline {
    Compilation,
    CacheEntryMemory,
}

impl RetainedBaseline {
    pub fn check_primary(self, source: &CollectionDescription) -> Result<()> {
        let dataset = match self {
            Self::Compilation => MssqlDataset::QueryCompilation,
            Self::CacheEntryMemory => {
                if !matches!(
                    source.observation,
                    SourceObservation::Snapshot {
                        header: None,
                        scope: Some(EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { .. })),
                        ..
                    }
                ) {
                    return Err(DeliveryProblem::UnsupportedSchema.error());
                }
                MssqlDataset::CacheEntryMemory
            }
        };
        if !has_native_snapshot(source, dataset) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedDefinition {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

impl RetainedDefinition {
    pub fn for_analysis(analysis: Analysis) -> Option<Self> {
        match analysis {
            Analysis::Compilation => Some(Self::QueryStoreCompilation),
            Analysis::PageServerReads => Some(Self::QueryStoreRuntime),
            Analysis::CompletedSpills => Some(Self::CachedStatement),
            _ => None,
        }
    }

    pub fn family(self) -> EvidenceFamily {
        match self {
            Self::QueryStoreCompilation | Self::QueryStoreRuntime => EvidenceFamily::QueryDefinitions,
            Self::CachedStatement => EvidenceFamily::ObjectDefinitions,
        }
    }

    pub fn check_primary(self, source: &CollectionDescription) -> Result<()> {
        let matches = source.target.engine() == engine_ids::MSSQL
            && source.target.database().is_some()
            && match self {
                Self::QueryStoreRuntime => {
                    source.partition == SourcePartition::Target
                        && source.query_history().is_some_and(|history| history.is_valid())
                }
                Self::QueryStoreCompilation => has_native_snapshot(source, MssqlDataset::QueryCompilation),
                Self::CachedStatement => has_native_snapshot(source, MssqlDataset::CachedRuntime),
            };
        if !matches {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(())
    }
}

fn has_native_snapshot(source: &CollectionDescription, dataset: MssqlDataset) -> bool {
    source.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Mssql(dataset))
}
