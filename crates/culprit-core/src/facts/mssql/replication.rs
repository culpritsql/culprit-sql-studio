//! Project the closed union into SQL Server's typed replication records.
use crate::facts::{EngineFact, MssqlFact};
use culprit_mssql::replication::{hyperscale::MssqlReplicationScope, samples::Sample};

impl EngineFact {
    pub(crate) fn replication_sample(&self) -> Option<Sample<'_>> {
        let Self::Mssql(fact) = self else { return None };
        Some(match fact {
            MssqlFact::AvailabilityGroup(row) => Sample::Availability(row),
            MssqlFact::GeoLink(row) => Sample::Geo(row),
            MssqlFact::HyperscaleReplica(row) => Sample::Hyperscale(row),
            MssqlFact::AzureReplicaState(row) => Sample::AzureLocal(row),
            _ => return None,
        })
    }

    pub(crate) fn replication_topology_header(&self) -> Option<(&MssqlReplicationScope, bool)> {
        let Self::Mssql(MssqlFact::MssqlReplicationScope { scope, database_writable }) = self else { return None };
        Some((scope, *database_writable))
    }
}
