//! Bind the owner-declared history to the live or saved collection envelope.
use super::SourceObservation;
use crate::telemetry::{NativeResourceReplicaRole, ResourceMeasurement};
use culprit_mssql::resources::readable_history::MssqlReadableResourceHistory;

pub fn readable_resource_observation(history: MssqlReadableResourceHistory) -> SourceObservation {
    SourceObservation::engine_retained_samples(
        history.history.clone(),
        crate::facts::MssqlFact::MssqlReadableResources(Box::new(history)),
    )
}

pub(crate) fn readable_resource_accepts(history: &MssqlReadableResourceHistory, sample: &ResourceMeasurement) -> bool {
    let role = sample.replica_role.map(|NativeResourceReplicaRole::MssqlDbResourceStats(role)| role);
    sample.is_valid() && history.accepts_point(&sample.at, sample.replica_id.as_deref(), role, &sample.metrics)
}

#[cfg(test)]
mod tests;
