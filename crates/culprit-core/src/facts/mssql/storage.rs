//! Bind captured SQL Server storage rows to the native observation union.
use crate::{Observation, ObservationBody, Result, facts::MssqlFact};
use culprit_mssql::{operations::storage::OperationalRows, resources::space::SpaceReading};

pub fn bind_operational_rows(source: &str, rows: OperationalRows) -> Result<Vec<Observation>> {
    let space = |reading: SpaceReading| {
        let point = Observation::sample(source, reading.key, ObservationBody::OperationalSpace(reading.space));
        point.is_valid().then_some(point).ok_or_else(culprit_mssql::row::invalid_data)
    };
    Ok(match rows {
        OperationalRows::Spaces(rows) => rows.into_iter().map(space).collect::<Result<_>>()?,
        OperationalRows::Files { spaces, files } => spaces
            .into_iter()
            .map(space)
            .chain(files.into_iter().map(|file| {
                Ok(Observation::sample(
                    source,
                    file.key()?,
                    ObservationBody::Engine(MssqlFact::MssqlDatabaseFile(Box::new(file)).into()),
                ))
            }))
            .collect::<Result<_>>()?,
        OperationalRows::Sequences(rows) => rows
            .into_iter()
            .map(|row| Observation::sample(source, row.key, ObservationBody::Sequence(row.capacity)))
            .collect(),
        // The scan retains this read directly. Only selected capture needs a custody row.
        OperationalRows::SuspectPages(_) => Vec::new(),
    })
}
