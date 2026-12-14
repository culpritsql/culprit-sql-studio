//! Bind catalog and independently observed replica properties to the selected original database.
use super::{CollectionDescription, Result};
use culprit_model::error::Error;
use culprit_mssql::catalog::database_properties::{DatabasePropertiesObservation, DatabasePropertiesRead};
use culprit_protocol::CollectionStop;
use culprit_protocol::ObservationReadContext;

pub fn database_properties_read<'a>(
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<DatabasePropertiesRead> {
    let (coverage, observation) = source.operational_mssql_point::<DatabasePropertiesObservation>(rows)?;
    let context = ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) };
    let read = DatabasePropertiesRead {
        target: source.target.clone(),
        context,
        source: coverage.clone(),
        observation: observation.cloned().map(Box::new),
        read_complete,
    };
    read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
