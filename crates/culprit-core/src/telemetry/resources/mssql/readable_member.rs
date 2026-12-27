//! Bind the owner-declared history to the live or saved collection envelope.
use crate::telemetry::NativeResourceReplicaRole;

impl From<NativeResourceReplicaRole> for culprit_mssql::resources::readable_history::MssqlResourceReplicaRole {
    fn from(role: NativeResourceReplicaRole) -> Self {
        match role {
            NativeResourceReplicaRole::MssqlDbResourceStats(role) => role,
        }
    }
}

#[cfg(test)]
mod tests;
