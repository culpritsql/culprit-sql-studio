use super::*;

use culprit_core::telemetry::{CollectionDescription, MssqlDataset, SnapshotDataset};
pub(super) fn baseline_selection<'a>(
    companions: &'a selection::CompanionReadPlan,
    source: &CollectionDescription,
) -> Result<Option<(&'a String, SnapshotDataset)>> {
    Ok(match (&companions.compilation_baseline, &companions.cache_baseline) {
        (Some(range), None) => {
            Some((range, culprit_core::telemetry::SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)))
        }
        (None, Some(range)) => {
            if !matches!(
                source.observation,
                SourceObservation::Snapshot {
                    header: None,
                    scope: Some(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::CacheEntryMemoryScope { .. }
                    )),
                    ..
                }
            ) {
                return Err(DeliveryProblem::UnsupportedSchema.error());
            }
            Some((range, culprit_core::telemetry::SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory)))
        }
        (None, None) => None,
        (Some(_), Some(_)) => return Err(DeliveryProblem::InvalidContract.error()),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DefinitionKind {
    QueryStoreCompilation,
    QueryStoreRuntime,
    CachedStatement,
}

impl DefinitionKind {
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

    pub fn accepts_primary(self, source: &culprit_core::telemetry::CollectionDescription) -> bool {
        if source.target.engine() != culprit_core::engine_ids::MSSQL || source.target.database().is_none() {
            return false;
        }
        match self {
            Self::QueryStoreRuntime => {
                source.partition == culprit_core::telemetry::SourcePartition::Target
                    && source.query_history().is_some_and(|history| history.is_valid())
            }
            Self::QueryStoreCompilation | Self::CachedStatement => {
                let dataset = if self == Self::QueryStoreCompilation {
                    culprit_core::telemetry::SnapshotDataset::Mssql(MssqlDataset::QueryCompilation)
                } else {
                    culprit_core::telemetry::SnapshotDataset::Mssql(MssqlDataset::CachedRuntime)
                };
                source.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == dataset)
            }
        }
    }
}
