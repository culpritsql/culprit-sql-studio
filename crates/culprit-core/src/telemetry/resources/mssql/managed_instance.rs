//! Concrete union binding for the SQL Server managed-instance history source.
use super::{CollectionDescription, SourceObservation};
use culprit_protocol::SourcePartition;

pub use culprit_mssql::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS, MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS,
    MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS, MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceLayout,
    MssqlManagedInstanceResourceSample,
};

pub const MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE: &str =
    culprit_mssql::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id;

pub(crate) fn managed_instance_history_matches(
    history: &MssqlManagedInstanceResourceHistory,
    source: &CollectionDescription,
) -> bool {
    source.source == MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE
        && source.partition == SourcePartition::Target
        && history.matches_target(&source.target)
}

pub fn managed_instance_observation(history: MssqlManagedInstanceResourceHistory) -> SourceObservation {
    SourceObservation::bounded_samples(
        history.from.clone(),
        history.until.clone(),
        history.observed_at.clone(),
        history.coverage.clone(),
        crate::facts::MssqlFact::MssqlManagedInstanceResourcesScope(Box::new(history)),
    )
}

#[cfg(test)]
mod tests;

mod read;
pub use read::{CapturedManagedInstanceResourceRead, RecordedManagedInstanceResourceRead};
pub(crate) use read::{managed_instance_history, validate_managed_instance_sample};
