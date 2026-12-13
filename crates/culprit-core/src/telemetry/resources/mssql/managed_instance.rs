//! Concrete union binding for the SQL Server managed-instance history source.
use super::{CollectionDescription, SourceObservation};

use culprit_mssql::resources::managed_instance::MssqlManagedInstanceResourceHistory;

pub const MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE: &str =
    culprit_mssql::read_sources::resources::MANAGED_INSTANCE_RESOURCES.id;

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
