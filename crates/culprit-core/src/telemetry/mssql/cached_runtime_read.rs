//! Bind the closed observation and tagged dataset to the native cache authority.
use crate::telemetry::{
    CollectionDescription, NativeDataset, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, TelemetryRecord,
};
use culprit_mssql::plan_cache::runtime::read::{ScannedParts, StatementRecord, StatementSnapshot, StatementSource};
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
        self.observation.is_plain_state()
    }

    fn scanned_parts(&mut self) -> Option<ScannedParts<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None | Some(SnapshotCaptureHeader::LocalResource { .. }),
            scope: None,
        } = &mut self.observation
        else {
            return None;
        };
        Some(ScannedParts {
            target: &mut self.target,
            partition: &mut self.partition,
            source: &mut self.source,
            sources: &mut snapshot.sources,
        })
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

#[cfg(test)]
mod tests;
