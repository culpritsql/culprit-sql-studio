//! Bind the closed observation and tagged dataset to the native cache authority.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::{NativeDataset, SourceObservation, TelemetryRecord};
use culprit_mssql::plan_cache::runtime::{
    CachedStatementRuntime,
    read::{RuntimeSample, StatementRecord, StatementSnapshot, StatementSource},
};
use culprit_mssql::plan_capture::cache::CacheRead;

pub type CachedRuntimeRead =
    culprit_mssql::plan_cache::runtime::read::CachedRuntimeRead<CollectionDescription, crate::Observation>;

impl StatementSource for CollectionDescription {
    type Dataset = SnapshotDataset;
    type Runtime = crate::Observation;

    fn original_statement<'a>(
        &self,
        record: &'a TelemetryRecord,
    ) -> culprit_model::Result<Option<StatementRecord<'a, Self::Runtime>>> {
        match record {
            TelemetryRecord::Operational(row) => Ok(Some(StatementRecord::Runtime(row))),
            TelemetryRecord::ObjectDefinition(row) => Ok(row
                .fact
                .stored_mssql_statement(self)?
                .map(|statement| StatementRecord::Definition { source: &row.source, key: &row.key, statement })),
            _ => Ok(None),
        }
    }

    fn statement_snapshot(&self) -> Option<StatementSnapshot<'_, Self::Dataset>> {
        Some(StatementSnapshot {
            selection: self.cache_read()?,
            snapshot: self.observation.snapshot()?,
            target: &self.target,
            partition: &self.partition,
            source: &self.source,
            continuity: &self.continuity,
            plain: self.plain_cache_header(),
        })
    }

    fn plain_cache_header(&self) -> bool {
        matches!(
            self.observation,
            SourceObservation::Snapshot { header: None, scope: None, .. }
                | SourceObservation::PagedSnapshot { header: None, scope: None, .. }
        )
    }

    fn cache_read(&self) -> Option<CacheRead> {
        let dataset = self.observation.snapshot_dataset()?.try_map_native(NativeDataset::mssql)?;
        CacheRead::from_dataset(dataset)
    }
}

impl CollectionDescription {
    pub(in crate::telemetry) fn accepts_cache_point(&self, row: &crate::Observation) -> bool {
        let fact = match row.body.engine_fact() {
            Some(crate::facts::EngineFact::Mssql(fact)) => Some(fact),
            _ => None,
        };
        CacheRead::accepts_operational(self, fact, row.observed_sample())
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
