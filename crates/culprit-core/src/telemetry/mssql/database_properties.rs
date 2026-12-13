//! Bind catalog and independently observed replica properties to the selected original database.
use super::{CollectionDescription, Result, SnapshotDataset};
use culprit_model::error::Error;
use culprit_mssql::catalog::database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead,
};
use culprit_protocol::CollectionStop;
use culprit_protocol::ObservationReadContext;

pub(crate) fn database_properties_point_fits_source(
    point: &DatabasePropertiesObservation,
    source: &CollectionDescription,
) -> bool {
    source.observation.snapshot().is_some_and(|header| {
        header.dataset == SnapshotDataset::Operational
            && header
                .sources
                .iter()
                .any(|coverage| coverage.source == DATABASE_PROPERTIES_SOURCE && coverage.records == 1)
    }) && source.snapshot_read_context().is_ok_and(|context| point.matches_context(&context))
}

pub fn database_properties_read<'a>(
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<DatabasePropertiesRead> {
    let (coverage, point) = source.operational_mssql_point(DATABASE_PROPERTIES_SOURCE, rows)?;
    let observation = match point {
        Some(crate::facts::MssqlFact::DatabaseProperties(point)) => Some(point.clone()),
        None => None,
        _ => return Err(culprit_model::locate_error!(invalid())),
    };
    let context = ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) };
    let read = DatabasePropertiesRead {
        target: source.target.clone(),
        context,
        source: coverage.clone(),
        observation,
        read_complete,
    };
    read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
