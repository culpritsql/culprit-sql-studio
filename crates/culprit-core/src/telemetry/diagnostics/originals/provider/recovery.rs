//! A missing row or a newly configured channel cannot clear a previous native failure.
use super::{CollectionDescription, ProviderIncident, ProviderIncidentSource, ReplicationIncident, TelemetryRecord};
use crate::telemetry::ReplicationFact;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;

impl ProviderIncident {
    /// This condition's original row key covers both the object incarnation and its configured objective.
    pub(in crate::telemetry) fn has_generation_bound_subject(&self) -> bool {
        matches!(self, Self::Postgres(incident) if incident.has_generation_bound_subject())
    }

    pub(in crate::telemetry) fn tracks_current_state(&self) -> bool {
        match self {
            Self::Mysql(incident) => incident.tracks_current_state(),
            Self::Postgres(incident) => incident.has_generation_bound_subject(),
            Self::ReplicationPressure { .. } => true,
            Self::Replication { problem } => matches!(
                problem,
                ReplicationIncident::ChannelStopped { .. } | ReplicationIncident::MovementSuspended { .. }
            ),
            _ => false,
        }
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
                (Self::Mysql(MysqlIncidentFamily::ThreadPool), crate::ObservationBody::CounterSet(_)) => header
                    .observation
                    .snapshot()
                    .and_then(|snapshot| row.recorded_thread_group(snapshot))
                    .is_some_and(|point| point.accepting_work()),
                (Self::Postgres(PostgresIncidentFamily::TimescaleJobs), _) => {
                    header
                        .timescale_original()
                        .and_then(|original| original.freshness(row))
                        .and_then(|point| point.behind_objective())
                        == Some(false)
                }
                (Self::Mysql(family @ (MysqlIncidentFamily::Galera | MysqlIncidentFamily::Group)), _) => {
                    header
                        .replication_original()
                        .and_then(|original| original.recorded_member(row))
                        .and_then(|member| member.healthy())
                        == Some(family)
                }
                _ => false,
            },
            TelemetryRecord::Replication(row) if row.fits_source(header) => match (self, &row.fact) {
                (Self::Mysql(MysqlIncidentFamily::Channels), ReplicationFact::Native(point)) => {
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
