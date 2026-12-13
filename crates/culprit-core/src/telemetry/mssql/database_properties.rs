//! Bind catalog and independently observed replica properties to the selected original database.
use super::{CollectionDescription, Result, SnapshotDataset};
use culprit_model::error::Error;
pub use culprit_mssql::catalog::database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead, DatabasePropertyCode,
    DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    MssqlDatabaseReplicaRoleUnavailable,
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

pub fn database_properties_read(
    source: &CollectionDescription,
    rows: Vec<crate::Observation>,
    read_complete: bool,
) -> Result<DatabasePropertiesRead> {
    let header = source.observation.snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if header.dataset != SnapshotDataset::Operational {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let coverage = header
        .sources
        .iter()
        .find(|row| row.source == DATABASE_PROPERTIES_SOURCE)
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?
        .clone();
    let mut observation = None;
    for row in rows.into_iter().filter(|row| row.source == DATABASE_PROPERTIES_SOURCE) {
        if !row.is_valid() || observation.is_some() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::DatabaseProperties(point),
        )) = row.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        observation = Some(point);
    }
    let context = ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) };
    let read =
        DatabasePropertiesRead { target: source.target.clone(), context, source: coverage, observation, read_complete };
    read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
