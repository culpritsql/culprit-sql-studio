//! A missing row or a newly configured channel cannot clear a previous native failure.
use super::{
    CollectionDescription, ObservationBody, ProviderIncident, ProviderIncidentSource, ReplicationIncident,
    TelemetryRecord,
};
use crate::telemetry::ReplicationFact;

impl ProviderIncident {
    /// This condition's original row key covers both the object incarnation and its configured objective.
    pub(in crate::telemetry) fn has_generation_bound_subject(&self) -> bool {
        matches!(self, Self::TimescaleMaterializationLate { .. })
    }
    pub(in crate::telemetry) fn tracks_current_state(&self) -> bool {
        matches!(
            self,
            Self::ReplicationPressure { .. }
                | Self::TimescaleMaterializationLate { .. }
                | Self::ThreadPoolGroupStalled { .. }
                | Self::GaleraNonPrimary
                | Self::GaleraDisconnected
                | Self::GroupMemberUnreachable { .. }
                | Self::GroupMemberError { .. }
                | Self::Replication {
                    problem: ReplicationIncident::ChannelStopped { .. } | ReplicationIncident::MovementSuspended { .. }
                }
        )
    }
}

impl ProviderIncidentSource {
    pub(in crate::telemetry) fn observes_healthy(
        self,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        match record {
            TelemetryRecord::Operational(row) => match (self, &row.body) {
                (Self::MariaThreadPool, crate::ObservationBody::CounterSet(_)) => header
                    .observation
                    .snapshot()
                    .and_then(|snapshot| {
                        culprit_mysql_knowledge::thread_pool::read_group(snapshot.records, &snapshot.sources, row)
                    })
                    .is_some_and(|point| point.accepting_work()),
                (Self::TimescaleJobs, _) => {
                    header
                        .timescale_original()
                        .and_then(|original| original.freshness(row))
                        .and_then(|point| point.behind_objective())
                        == Some(false)
                }
                (Self::GaleraComponent | Self::GroupMembership, _) => {
                    use culprit_mysql_knowledge::incidents::IncidentFamily;
                    let health = header
                        .replication_original()
                        .and_then(|original| original.recorded_member(row))
                        .and_then(|member| member.healthy());
                    matches!(
                        (self, health),
                        (Self::GaleraComponent, Some(IncidentFamily::Galera))
                            | (Self::GroupMembership, Some(IncidentFamily::Group))
                    )
                }
                _ => false,
            },
            TelemetryRecord::Replication(row) if row.fits_source(header) => match (self, &row.fact) {
                (Self::MysqlChannels, ReplicationFact::Native(point)) => {
                    row.source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE
                        && culprit_mysql_knowledge::incidents::channel_is_running(&point.measurements)
                }
                (Self::AvailabilityGroups, ReplicationFact::Engine(_)) => matches!(
                    row.fact.owner_sample().and_then(|sample| sample.availability_movement(&row.source)),
                    Some(culprit_mssql::replication::samples::AvailabilityMovement::Running)
                ),
                _ => false,
            },
            _ => false,
        }
    }
}
