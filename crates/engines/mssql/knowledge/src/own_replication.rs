//! SQL Server's rows about availability groups, geo copies and the replicas of Azure SQL.
use crate::{
    facts::MssqlFact,
    redact::{redact_availability_replica, redact_geo_link, redact_hyperscale_replica},
    replication::samples::{OwnedSample, Sample},
};
use culprit_check_kit::{
    own_replication::{OwnReplication, ReplicationRow},
    replication::Details,
};
use culprit_model::{Result, redact::public, replication::ReplicationCondition};
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, StateSnapshotDescription, source_observation::CollectionSource,
};

impl ReplicationRow for Sample<'_> {
    fn key(&self) -> String {
        Sample::key(*self)
    }

    fn is_valid(&self) -> bool {
        Sample::is_valid(*self)
    }

    fn accepts_source(&self, source: &str) -> bool {
        Sample::accepts_source(*self, source)
    }

    fn needs_member(&self) -> bool {
        self.requires_topology()
    }

    fn conditions(&self) -> Vec<ReplicationCondition> {
        Sample::conditions(*self)
    }

    fn details(&self) -> Details {
        Sample::details(*self)
    }
}

impl<Request, Source, Row> OwnReplication for MssqlFact<Request, Source, Row> {
    type Row<'a>
        = Sample<'a>
    where
        Self: 'a;

    fn replication_row(&self) -> Option<Sample<'_>> {
        Some(match self {
            Self::AvailabilityGroup(row) => Sample::Availability(row),
            Self::GeoLink(row) => Sample::Geo(row),
            Self::HyperscaleReplica(row) => Sample::Hyperscale(row),
            Self::AzureReplicaState(row) => Sample::AzureLocal(row),
            _ => return None,
        })
    }

    fn names_member_of<Dataset>(
        &self,
        source: &impl CollectionSource,
        snapshot: &StateSnapshotDescription<DatasetFields<Dataset>>,
    ) -> Option<bool> {
        let Self::MssqlReplicationScope { scope, database_writable } = self else { return None };
        Some(scope.fits_capture(source, snapshot, *database_writable))
    }

    fn names_member_at(&self, context: &NativeReadContext) -> bool {
        let Self::MssqlReplicationScope { scope, database_writable } = self else { return false };
        context.database_writable == Some(*database_writable) && scope.is_valid_for(context)
    }

    fn was_given_by(&self, member: &Self, context: &NativeReadContext) -> bool {
        let Self::MssqlReplicationScope { scope, .. } = member else { return false };
        self.replication_row().is_some_and(|row| row.matches_topology_read(scope, context))
    }

    fn redact_replication_for_sharing(&mut self) -> Result<()> {
        match self {
            Self::AvailabilityGroup(sample) => redact_availability_replica(sample),
            Self::GeoLink(sample) => redact_geo_link(sample),
            Self::HyperscaleReplica(replica) => redact_hyperscale_replica(replica),
            // Its IDs, clocks and counts hold nothing to hide.
            Self::AzureReplicaState(_) => {}
            Self::MssqlReplicationScope { scope, database_writable } => public((scope, database_writable)),
            _ => return Err(CollectionStop::InvalidPage.error()),
        }
        Ok(())
    }
}

impl<Request, Source, Row> From<OwnedSample> for MssqlFact<Request, Source, Row> {
    fn from(sample: OwnedSample) -> Self {
        match sample {
            OwnedSample::Availability(row) => Self::AvailabilityGroup(row),
            OwnedSample::Geo(row) => Self::GeoLink(row),
            OwnedSample::Hyperscale(row) => Self::HyperscaleReplica(row),
            OwnedSample::AzureLocal(row) => Self::AzureReplicaState(row),
        }
    }
}

#[cfg(test)]
mod tests;
