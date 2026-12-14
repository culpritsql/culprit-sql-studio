//! A current failure requires the native verdict and the identity of the resource that reported it.
#[cfg(test)]
use super::TelemetryRecord;
use super::{
    CollectionDescription, MssqlDiagnosticIncident, MssqlIncidentFamily, MysqlDiagnosticIncident,
    PostgresDiagnosticIncident, ProviderIncident, ProviderIncidentSource,
};
use crate::telemetry::{ReplicationFact, ReplicationObservation};
use culprit_model::ObservationBounds;
#[cfg(test)]
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
#[cfg(test)]
use culprit_mssql::replication::samples::AvailabilityReplicaSample;
use culprit_mysql_knowledge::incidents::MysqlIncidentFamily;
use culprit_postgres_knowledge::incident_history::PostgresIncidentFamily;
use culprit_postgres_knowledge::replication::slot::PostgresSlotLoss;
#[cfg(test)]
use culprit_protocol::SourcePartition;
use culprit_protocol::TelemetryStream;
#[cfg(test)]
use {
    crate::telemetry::{DiagnosticOriginalCondition, SnapshotDataset, SourceObservation, StateSnapshotDescription},
    culprit_mssql::replication::{
        MSSQL_REPLICATION_STATE_SOURCE,
        samples::{AVAILABILITY_STATE_SOURCE, MssqlReplicaDatabaseProgress},
    },
};
mod gtids;
pub use gtids::mysql_purged_gtids_from_observation;

impl ProviderIncident {
    pub(super) fn from_replication(
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        row: &ReplicationObservation,
    ) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        if !snapshot.accepts(TelemetryStream::ReplicationSamples, &row.source) || !row.fits_source(source) {
            return None;
        }
        let incident = match (family, &row.fact) {
            (ProviderIncidentSource::Postgres(PostgresIncidentFamily::Slots), ReplicationFact::Native(point)) => {
                let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
                Self::Postgres(PostgresDiagnosticIncident::SlotLost(PostgresSlotLoss::from_record(
                    &row.source,
                    point,
                    &bounds,
                )?))
            }
            (ProviderIncidentSource::Mysql(MysqlIncidentFamily::Channels), ReplicationFact::Native(point))
                if row.source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE =>
            {
                Self::Mysql(MysqlDiagnosticIncident::ChannelStopped(
                    culprit_mysql_knowledge::incidents::channel_failure(&point.measurements)?,
                ))
            }
            (ProviderIncidentSource::Mssql(MssqlIncidentFamily::AvailabilityGroups), ReplicationFact::Engine(_)) => {
                Self::Mssql(MssqlDiagnosticIncident::from_movement(row.fact.owner_sample()?, &row.source)?)
            }
            _ => return None,
        };
        (incident.source() == family && incident.native().is_valid()).then_some(incident)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AVAILABILITY_STATE_SOURCE, AvailabilityReplicaSample, CollectionDescription, DiagnosticOriginalCondition,
        MSSQL_REPLICATION_STATE_SOURCE, MssqlDiagnosticIncident, MssqlIncidentFamily, MssqlReplicaDatabaseProgress,
        NativeIdentity, ProviderIncident, ProviderIncidentSource, ReplicationFact, ReplicationObservation,
        SharedResourceIdentity, SharedResourceKind, SnapshotDataset, SourceContinuity, SourceObservation,
        SourcePartition, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord,
    };

    #[test]
    fn availability_incidents_and_recovery_use_the_same_local_movement_verdict() {
        let scope = ProviderIncidentSource::Mssql(MssqlIncidentFamily::AvailabilityGroups);
        let source = CollectionDescription {
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "app",
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("instance"),
                    native: NativeIdentity::new("member"),
                }),
                epoch: Some("instance-start".into()),
            },
            source: MSSQL_REPLICATION_STATE_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Replication,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(AVAILABILITY_STATE_SOURCE.into(), 1)],
            }),
        };
        assert_eq!(ProviderIncidentSource::classify(&source), Some((scope, culprit_model::MeasurementScope::Database)));
        for (is_local, is_suspended, problem, recovery) in [
            (Some(true), Some(true), true, false),
            (Some(true), Some(false), false, true),
            (Some(true), None, false, false),
            (Some(false), Some(false), false, false),
            (None, Some(true), false, false),
        ] {
            let record = TelemetryRecord::Replication(ReplicationObservation {
                source: AVAILABILITY_STATE_SOURCE.into(),
                fact: ReplicationFact::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::AvailabilityGroup(Box::new(AvailabilityReplicaSample {
                        group_id: "11111111-2222-3333-4444-555555555555".into(),
                        group_database_id: "22222222-3333-4444-5555-666666666666".into(),
                        replica_id: "33333333-4444-5555-6666-777777777777".into(),
                        is_local,
                        progress: MssqlReplicaDatabaseProgress { is_suspended, ..Default::default() },
                        ..Default::default()
                    })),
                )),
            });
            let restored: TelemetryRecord = serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
            for record in [&record, &restored] {
                assert_eq!(
                    matches!(
                        DiagnosticOriginalCondition::from_record(&source, record),
                        Some(DiagnosticOriginalCondition::Provider {
                            incident: ProviderIncident::Mssql(MssqlDiagnosticIncident::MovementSuspended { .. }),
                        })
                    ),
                    problem
                );
                assert_eq!(scope.observes_healthy(&source, record), recovery);
            }
        }
    }
}
