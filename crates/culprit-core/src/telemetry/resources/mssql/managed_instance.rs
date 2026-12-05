//! Concrete union binding for the SQL Server managed-instance history source.
use super::*;

pub use culprit_mssql::resources::managed_instance::{
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS, MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS,
    MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS, MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
    MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceLayout, MssqlManagedInstanceResourceSample,
};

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

pub(crate) fn measurement_matches(native: &MssqlManagedInstanceResourceSample, sample: &ResourceMeasurement) -> bool {
    native.is_valid()
        && sample.at == native.ended_at
        && sample.replica_id.is_none()
        && sample.replica_role.is_none()
        && sample.data_io_accounting == DataIoAccounting::Unknown
        && sample.metrics.len() == 1
        && sample.metrics[0].key == "cpu"
        && sample.metrics[0].scope == crate::MeasurementScope::Server
        && sample.metrics[0].unit == ResourceUnit::Percent
        && sample.metrics[0].statistic == ResourceStatistic::Mean
        && sample.metrics[0].period_ms == Some(MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS)
        && sample.metrics[0].limit_basis == ResourceLimitBasis::InstanceLimit
        && sample.metrics[0].value == native.avg_cpu_percent.as_deref().and_then(|value| value.parse::<f64>().ok())
}

pub(crate) fn accepts_managed_instance_measurement(
    history: &MssqlManagedInstanceResourceHistory,
    sample: &ResourceMeasurement,
) -> bool {
    sample
        .mssql_managed_instance
        .as_ref()
        .is_some_and(|native| measurement_matches(native, sample) && history.accepts(native))
}

#[cfg(test)]
mod tests;

mod read;
pub use read::*;
