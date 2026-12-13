//! A current failure requires the native verdict and the identity of the resource that reported it.
use super::{
    CollectionDescription, Deserialize, MeasurementScope, ObservationBounds, ProviderIncidentSource, Serialize, TS,
};
#[cfg(test)]
use super::{ProviderIncident, TelemetryRecord};
use crate::telemetry::valid_key;
use crate::telemetry::{ReplicationFact, ReplicationObservation};
#[cfg(test)]
use culprit_model::{
    NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{i18n::Message, message};
use culprit_mssql::replication::samples::{AvailabilityMovement, AvailabilityReplicaSample};
#[cfg(test)]
use culprit_protocol::SourcePartition;
use culprit_protocol::{NativeRecordIdentity, TelemetryStream};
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ReplicationIncident {
    SlotLost { slot: String, reason: Option<String> },
    ChannelStopped { channel: String, receiver: Option<u32>, applier: Option<u32> },
    MovementSuspended { group: String, database: String, replica: String, reason: Option<String> },
}

impl ReplicationIncident {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::SlotLost { .. } => Some(crate::engines::admission_ids::POSTGRES),
            Self::ChannelStopped { .. } => Some(crate::engines::admission_ids::MYSQL),
            Self::MovementSuspended { .. } => Some(crate::engines::admission_ids::MSSQL),
        }
    }

    pub(super) fn from_record(
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        row: &ReplicationObservation,
    ) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        if !snapshot.accepts(TelemetryStream::ReplicationSamples, &row.source) || !row.fits_source(source) {
            return None;
        }
        match (family, &row.fact) {
            (ProviderIncidentSource::PostgresSlots, ReplicationFact::Native(point))
                if row.source == culprit_postgres_knowledge::replication::slot_source() =>
            {
                let data = &point.measurements;
                let slot = point.slot_name.as_ref()?;
                let properties = &data.properties;
                let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
                (data.scope == MeasurementScope::Server
                    && data.identity.id == row.source
                    && data.identity.qualifiers.get("native_id") == Some(slot)
                    && properties.get("name") == Some(slot)
                    && properties.get("slot_name") == Some(slot)
                    && properties.get("kind")? == "slot"
                    && properties.get("wal_status")? == "lost"
                    && bounds.contains(properties.get("observed_at")?))
                .then(|| Self::SlotLost { slot: slot.clone(), reason: properties.get("invalidation_reason").cloned() })
            }
            (ProviderIncidentSource::MysqlChannels, ReplicationFact::Native(point))
                if row.source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE =>
            {
                let failure = culprit_mysql_knowledge::incidents::channel_failure(&point.measurements)?;
                Some(Self::ChannelStopped {
                    channel: failure.channel.to_owned(),
                    receiver: failure.receiver,
                    applier: failure.applier,
                })
            }
            (ProviderIncidentSource::AvailabilityGroups, ReplicationFact::Engine(_)) => {
                let AvailabilityMovement::Suspended { group, database, replica, reason } =
                    row.fact.owner_sample()?.availability_movement(&row.source)?
                else {
                    return None;
                };
                Some(Self::MovementSuspended {
                    group: group.into(),
                    database: database.into(),
                    replica: replica.into(),
                    reason: reason.map(str::to_owned),
                })
            }
            _ => None,
        }
    }
    pub(super) fn source(&self) -> ProviderIncidentSource {
        match self {
            Self::SlotLost { .. } => ProviderIncidentSource::PostgresSlots,
            Self::ChannelStopped { .. } => ProviderIncidentSource::MysqlChannels,
            Self::MovementSuspended { .. } => ProviderIncidentSource::AvailabilityGroups,
        }
    }
    pub(super) fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Replication { source, .. } = identity else { return false };
        match self {
            Self::SlotLost { .. } => source == culprit_postgres_knowledge::replication::slot_source(),
            Self::ChannelStopped { .. } => source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE,
            Self::MovementSuspended { group, database, replica, .. } => {
                AvailabilityReplicaSample::matches_replica(group, database, replica, identity)
            }
        }
    }

    pub(super) fn valid(&self) -> bool {
        match self {
            Self::SlotLost { slot, reason } => valid_key(slot) && reason.as_deref().is_none_or(valid_key),
            Self::ChannelStopped { channel, receiver, applier } => {
                culprit_mysql_knowledge::incidents::valid_channel_failure(channel, *receiver, *applier)
            }
            Self::MovementSuspended { group, database, replica, reason } => {
                AvailabilityReplicaSample::valid_replica(group, database, replica)
                    && reason.as_deref().is_none_or(valid_key)
            }
        }
    }
    pub(super) fn title(&self) -> Message {
        match self {
            Self::SlotLost { slot, reason: Some(reason) } => {
                message!("incident.native.slot.reason", slot = slot, reason = reason)
            }
            Self::SlotLost { slot, .. } => message!("incident.native.slot.lost", slot = slot),
            Self::ChannelStopped { channel, receiver, applier } => {
                culprit_mysql_knowledge::incidents::channel_failure_title(channel, *receiver, *applier)
            }
            Self::MovementSuspended { replica, reason, .. } => {
                culprit_mssql::replication::movement_suspended_title(replica, reason.as_deref())
            }
        }
    }
    pub(super) fn guidance(&self) -> Message {
        match self {
            Self::SlotLost { .. } => message!("incident.native.slot.next"),
            Self::ChannelStopped { receiver, applier, .. } => {
                culprit_mysql_knowledge::incidents::channel_failure_guidance(*receiver, *applier)
            }
            Self::MovementSuspended { .. } => culprit_mssql::replication::movement_suspended_guidance(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AVAILABILITY_STATE_SOURCE, AvailabilityReplicaSample, CollectionDescription, DiagnosticOriginalCondition,
        MSSQL_REPLICATION_STATE_SOURCE, MssqlReplicaDatabaseProgress, NativeIdentity, ProviderIncident,
        ProviderIncidentSource, ReplicationFact, ReplicationIncident, ReplicationObservation, SharedResourceIdentity,
        SharedResourceKind, SnapshotDataset, SourceContinuity, SourceObservation, SourcePartition,
        StateSnapshotDescription, StateSourceCoverage, TelemetryRecord,
    };

    #[test]
    fn availability_incidents_and_recovery_use_the_same_local_movement_verdict() {
        let scope = ProviderIncidentSource::AvailabilityGroups;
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
        assert_eq!(ProviderIncidentSource::classify(&source), Some(scope));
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
                            incident: ProviderIncident::Replication {
                                problem: ReplicationIncident::MovementSuspended { .. }
                            },
                        })
                    ),
                    problem
                );
                assert_eq!(scope.observes_healthy(&source, record), recovery);
            }
        }
    }
}
