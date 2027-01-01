//! Bind captured SQL Server storage rows to the native observation union.
use super::MssqlFact;
use culprit_core::{Observation, ObservationBody};
use culprit_mssql::operations::storage::OperationalRow;

pub(super) fn bind_storage_row(source: &str, row: OperationalRow) -> Observation {
    match row {
        OperationalRow::Allocation(reading) => Observation::engine_sample(
            source,
            reading.key,
            MssqlFact::MssqlOperationalSpace(Box::new(reading.space)).into(),
        ),
        OperationalRow::File { key, file } => {
            Observation::engine_sample(source, key, MssqlFact::MssqlDatabaseFile(Box::new(file)).into())
        }
        OperationalRow::Sequence(reading) => {
            Observation::sample(source, reading.key, ObservationBody::Sequence(reading.capacity))
        }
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
        let sequences = || OperationalRows::Sequences { rows: Vec::new(), all: 0 };
        let rows =
            |rows: OperationalRows, source| rows.into_samples(source, |row| super::bind_storage_row(source, row));
        assert!(rows(files(), FILE_CAPACITY.name).unwrap().is_empty());
        assert!(rows(files(), LOG_CAPACITY.name).is_err());
        assert!(rows(sequences(), SEQUENCE_CAPACITY.name).unwrap().is_empty());
        assert!(rows(sequences(), FILE_CAPACITY.name).is_err());
    }
}
