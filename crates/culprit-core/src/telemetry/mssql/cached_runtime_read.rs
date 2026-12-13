//! Bind the closed observation and tagged dataset to the native cache authority.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::{NativeDataset, SourceObservation};
use culprit_mssql::plan_cache::runtime::{
    CachedStatementRuntime,
    read::{RuntimeSample, StatementSnapshot, StatementSource},
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::DatasetFields;

pub type CachedRuntimeRead =
    culprit_mssql::plan_cache::runtime::read::CachedRuntimeRead<CollectionDescription, crate::Observation>;

impl StatementSource for CollectionDescription {
    type Dataset = SnapshotDataset;

    fn statement_snapshot(&self) -> Option<StatementSnapshot<'_, Self::Dataset>> {
        Some(StatementSnapshot {
            snapshot: self.observation.snapshot()?,
            target: &self.target,
            partition: &self.partition,
            source: &self.source,
            continuity: &self.continuity,
            plain: matches!(self.observation, SourceObservation::Snapshot { header: None, scope: None, .. }),
        })
    }

    fn cache_dataset(dataset: &Self::Dataset) -> Option<DatasetFields<MssqlDataset>> {
        dataset.try_map_native(NativeDataset::mssql)
    }

    fn partition_is_consistent(&self) -> bool {
        self.partition_is_consistent()
    }
}

impl RuntimeSample for crate::Observation {
    fn cached_runtime(&self) -> Option<&CachedStatementRuntime> {
        match &self.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedRuntime(sample),
            )) => Some(sample),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
