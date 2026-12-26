//! Bind captured SQL Server storage rows to the native observation union.
use crate::{Observation, ObservationBody, facts::MssqlFact};
use culprit_mssql::{
    operations::storage::{OperationalSample, SequenceReading},
    resources::{files::MssqlDatabaseFile, space::SpaceReading},
};

impl OperationalSample for Observation {
    fn allocation_sample(source: &str, reading: SpaceReading) -> Self {
        Self::sample(source, reading.key, ObservationBody::OperationalSpace(reading.space))
    }
    fn file_sample(source: &str, key: String, file: MssqlDatabaseFile) -> Self {
        Self::engine_sample(source, key, MssqlFact::MssqlDatabaseFile(Box::new(file)).into())
    }
    fn sequence_sample(source: &str, reading: SequenceReading) -> Self {
        Self::sample(source, reading.key, ObservationBody::Sequence(reading.capacity))
    }
}

#[cfg(test)]
mod tests {
    use culprit_mssql::operations::storage::{FILE_CAPACITY, LOG_CAPACITY};

    #[test]
    fn even_empty_operational_batches_keep_their_declared_native_population() {
        use culprit_mssql::operations::storage::OperationalRows;
        use culprit_mssql::sources::SEQUENCE_CAPACITY;

        let files = || OperationalRows::Files { spaces: Vec::new(), files: Vec::new(), unread_counts: Vec::new() };
        let sequences = || OperationalRows::Sequences(Vec::new());
        assert!(files().into_samples::<crate::Observation>(FILE_CAPACITY.name).unwrap().is_empty());
        assert!(files().into_samples::<crate::Observation>(LOG_CAPACITY.name).is_err());
        assert!(sequences().into_samples::<crate::Observation>(SEQUENCE_CAPACITY.name).unwrap().is_empty());
        assert!(sequences().into_samples::<crate::Observation>(FILE_CAPACITY.name).is_err());
    }
}
