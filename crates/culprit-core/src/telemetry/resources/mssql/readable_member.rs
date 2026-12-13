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

impl ResourceMeasurement {
    /// Project the observed role from the union. The native history decides whether it owns this point.
    pub(crate) fn belongs_to_readable_history(&self, history: &MssqlReadableResourceHistory) -> bool {
        let role = self.replica_role.map(|NativeResourceReplicaRole::MssqlDbResourceStats(role)| role);
        history.accepts_point(&self.at, self.replica_id.as_deref(), role, &self.metrics)
    }
}

#[cfg(test)]
mod tests;
