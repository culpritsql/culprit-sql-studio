//! What the replication of an engine says about an incident beyond its own verdict.
mod gtids;
pub use gtids::mysql_purged_gtids_from_observation;

#[cfg(test)]
mod tests {
    use super::super::{EngineIncident, ProviderIncident, ProviderIncidentSource};
    use crate::telemetry::{
        CollectionDescription, DiagnosticOriginalCondition, ReplicationFact, ReplicationObservation, SnapshotDataset,
        SourceObservation, StateSnapshotDescription, TelemetryRecord,
    };
    use culprit_model::{
        NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
    };
    use culprit_mssql::{
        diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily},
        replication::{
            MSSQL_REPLICATION_STATE_SOURCE,
            samples::{AVAILABILITY_STATE_SOURCE, AvailabilityReplicaSample, MssqlReplicaDatabaseProgress},
        },
    };
    use culprit_protocol::SourcePartition;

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
                            incident: ProviderIncident::Engine(EngineIncident::Mssql(
                                MssqlDiagnosticIncident::MovementSuspended { .. }
                            )),
                        })
                    ),
                    problem
                );
                assert_eq!(scope.observes_healthy(&source, record), recovery);
            }
        }
    }
}
