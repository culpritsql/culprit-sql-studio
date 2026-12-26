use super::admit_explanation;
use crate::SnapshotDraft as Snapshot;
use culprit_model::{engine_access::EngineAccess, error::Result};
use culprit_mssql::catalog::database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesReport, missing_original,
};

pub(crate) fn explain(snapshot: &mut Snapshot, access: EngineAccess) -> Option<Box<DatabasePropertiesReport>> {
    match snapshot_report(snapshot, access) {
        Ok(report) => report.map(Box::new),
        Err(error) => admit_explanation(
            snapshot,
            DATABASE_PROPERTIES_SOURCE.into(),
            culprit_model::message!("view.database_properties.invalid"),
            Err(error),
        ),
    }
}

fn snapshot_report(snapshot: &Snapshot, access: EngineAccess) -> Result<Option<DatabasePropertiesReport>> {
    if let Some(read) = culprit_mssql::facts::scan::database_properties(snapshot) {
        return culprit_mssql::catalog::database_properties::explain(read, access.resolved()).map(Some);
    }
    Ok(snapshot
        .sources
        .iter()
        .find(|source| source.source == DATABASE_PROPERTIES_SOURCE)
        .map(|source| missing_original(source.state)))
}

#[cfg(test)]
mod tests;
