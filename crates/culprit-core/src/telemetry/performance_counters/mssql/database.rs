//! Bind the closed original snapshot to SQL Server's selected database counter population.
use crate::telemetry::{CollectionDescription, SourceObservation};
use culprit_model::Result;
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::resources::performance::DatabaseCounterRead;
use culprit_protocol::{CollectionStop, NativeReadContext};

impl CollectionDescription {
    pub(crate) fn database_counter_read(&self) -> Result<DatabaseCounterRead<'_>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(crate::facts::EngineFact::Mssql(scope)) } =
            &self.observation
        else {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        };
        scope.database_counter_read(snapshot, self)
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
