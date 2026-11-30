//! A missing row or a newly configured channel cannot clear a previous native failure.
use super::*;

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
                (
                    Self::TimescaleJobs,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::TimescaleContinuousAggregate(_),
                    )),
                ) => {
                    TimescaleContinuousAggregate::from_freshness_record(header, row)
                        .and_then(|point| point.behind_objective())
                        == Some(false)
                }
                (Self::MariaThreadPool, crate::ObservationBody::CounterSet(_)) => {
                    MariadbThreadGroup::from_observation(header, row)
                        .is_some_and(|point| !point.stalled && point.queued == 0)
                }
                (
                    Self::GaleraComponent,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                        crate::facts::MysqlFact::MariadbGalera(point),
                    )),
                ) => {
                    row.source == point.source()
                        && point.fits_source(header)
                        && point.ready == Some(true)
                        && point.connected == Some(true)
                        && point.component_status.as_deref().is_some_and(|state| state.eq_ignore_ascii_case("Primary"))
                }
                (
                    Self::GroupMembership,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                        crate::facts::MysqlFact::MysqlGroupReplication(point),
                    )),
                ) => {
                    row.source == point.source()
                        && point.fits_source(header)
                        && matches!(point.as_ref(), MysqlGroupReplicationPoint::Member(member) if member.state == "ONLINE")
                }
                _ => false,
            },
            TelemetryRecord::Replication(row) if row.fits_source(header) => match (self, &row.fact) {
                (Self::MysqlChannels, ReplicationFact::Native(point)) => {
                    row.source == "replication-channels"
                        && replication::channel_name(&point.measurements).is_some()
                        && ["io_running", "sql_running"].into_iter().all(|thread| {
                            point
                                .measurements
                                .properties
                                .get(thread)
                                .is_some_and(|state| state.eq_ignore_ascii_case("yes"))
                        })
                }
                (
                    Self::AvailabilityGroups,
                    ReplicationFact::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::AvailabilityGroup(point),
                    )),
                ) => {
                    row.source == "availability-group-state"
                        && point.is_local == Some(true)
                        && point.progress.is_suspended == Some(false)
                }
                _ => false,
            },
            _ => false,
        }
    }
}
