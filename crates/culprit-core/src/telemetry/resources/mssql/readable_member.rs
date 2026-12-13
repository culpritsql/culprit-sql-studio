//! Bind the owner-declared history to the live or saved collection envelope.
use super::SourceObservation;
use crate::telemetry::NativeResourceReplicaRole;
use culprit_mssql::resources::readable_history::MssqlReadableResourceHistory;

pub fn readable_resource_observation(history: MssqlReadableResourceHistory) -> SourceObservation {
    SourceObservation::engine_retained_samples(
        history.history.clone(),
        crate::facts::MssqlFact::MssqlReadableResources(Box::new(history)),
    )
}

impl From<NativeResourceReplicaRole> for culprit_mssql::resources::readable_history::MssqlResourceReplicaRole {
    fn from(role: NativeResourceReplicaRole) -> Self {
        match role {
            NativeResourceReplicaRole::MssqlDbResourceStats(role) => role,
        }
    }
}

#[cfg(test)]
mod tests;
