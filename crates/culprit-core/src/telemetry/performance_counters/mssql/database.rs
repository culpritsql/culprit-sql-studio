//! Bind the closed original snapshot to SQL Server's selected database counter population.
use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription};
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::resources::performance::DatabaseCounterRead;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionStop, NativeReadContext};

fn database_counter_snapshot(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))
        && snapshot.is_valid()
}

pub fn database_performance_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    database_counter_snapshot(snapshot) && DatabaseCounterRead::population(&snapshot.sources).is_some()
}

impl CollectionDescription {
    pub(crate) fn database_counter_read(&self) -> Result<DatabaseCounterRead<'_>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope:
                Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::DatabasePerformanceCountersScope {
                    native_database,
                    database_writable,
                })),
        } = &self.observation
        else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        if !database_counter_snapshot(snapshot) {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let context = NativeReadContext {
            target: self.target.clone(),
            partition: self.partition.clone(),
            observed_from: snapshot.observed_from.clone(),
            observed_until: snapshot.observed_until.clone(),
            database_writable: Some(*database_writable),
        };
        DatabaseCounterRead::bind(context, native_database, &snapshot.sources)
    }
}

pub fn database_performance_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    source.database_counter_read().map(DatabaseCounterRead::into_context)
}

pub fn database_performance_sample_fits_source(sample: &NativeCounterSet, source: &CollectionDescription) -> bool {
    source.database_counter_read().is_ok_and(|read| read.accepts(sample))
}

#[cfg(test)]
mod tests;
