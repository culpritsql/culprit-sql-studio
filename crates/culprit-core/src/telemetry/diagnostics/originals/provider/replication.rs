//! A current failure requires the native verdict and the identity of the resource that reported it.
use super::*;
use culprit_mssql::replication::samples::{AVAILABILITY_STATE_SOURCE, AvailabilityMovement};
mod gtids;
pub use gtids::MysqlPurgedGtids;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ReplicationIncident {
    SlotLost { slot: String, reason: Option<String> },
    ChannelStopped { channel: String, receiver: Option<u32>, applier: Option<u32> },
    MovementSuspended { group: String, database: String, replica: String, reason: Option<String> },
}

impl ReplicationIncident {
    fn admission_owner(&self) -> Option<crate::EngineId> {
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
                if row.source == "pg_replication_slots" =>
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
                if row.source == "replication-channels" =>
            {
                let data = &point.measurements;
                let channel = channel_name(data)?;
                let receiver = stopped_thread(data, "io_running", "io-error-code", "last_io_errno");
                let applier = stopped_thread(data, "sql_running", "sql-error-code", "last_sql_errno");
                (receiver.is_some() || applier.is_some()).then(|| Self::ChannelStopped {
                    channel: channel.to_owned(),
                    receiver,
                    applier,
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
    pub(super) fn native_source(&self) -> &'static str {
        match self {
            Self::SlotLost { .. } => "pg_replication_slots",
            Self::ChannelStopped { .. } => "replication-channels",
            Self::MovementSuspended { .. } => AVAILABILITY_STATE_SOURCE,
        }
    }
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::SlotLost { slot, reason } => valid_key(slot) && reason.as_deref().is_none_or(valid_key),
            Self::ChannelStopped { channel, receiver, applier } => {
                (channel.is_empty() || valid_key(channel))
                    && (receiver.is_some() || applier.is_some())
                    && *receiver != Some(0)
                    && *applier != Some(0)
            }
            Self::MovementSuspended { group, database, replica, reason } => {
                [group, database, replica].into_iter().all(|s| crate::telemetry::replication::native_guid(s))
                    && reason.as_deref().is_none_or(valid_key)
            }
        }
    }
    pub(super) fn title(&self) -> String {
        match self {
            Self::SlotLost { slot, reason: Some(reason) } => {
                crate::t!("incident.native.slot.reason", slot = slot, reason = reason)
            }
            Self::SlotLost { slot, .. } => crate::t!("incident.native.slot.lost", slot = slot),
            Self::ChannelStopped { channel, receiver, applier } => {
                let name =
                    if channel.is_empty() { crate::t!("incident.native.channel.default") } else { channel.clone() };
                match (receiver, applier) {
                    (Some(r), Some(a)) => {
                        crate::t!(
                            "incident.native.channel.both",
                            channel = name,
                            receiver = r.to_string(),
                            applier = a.to_string()
                        )
                    }
                    (Some(code), _) => {
                        crate::t!("incident.native.channel.receiver", channel = name, code = code.to_string())
                    }
                    (_, Some(code)) => {
                        crate::t!("incident.native.channel.applier", channel = name, code = code.to_string())
                    }
                    _ => crate::t!("incident.native.channel.unknown", channel = name),
                }
            }
            Self::MovementSuspended { replica, reason, .. } => {
                culprit_mssql::replication::movement_suspended_title(replica, reason.as_deref())
            }
        }
    }
    pub(super) fn guidance(&self) -> String {
        match self {
            Self::SlotLost { .. } => crate::t!("incident.native.slot.next"),
            Self::ChannelStopped { applier: Some(1062), .. } => crate::t!("incident.native.channel.duplicate"),
            Self::ChannelStopped { applier: Some(1032), .. } => crate::t!("incident.native.channel.missing"),
            Self::ChannelStopped { receiver: Some(1045), .. } => crate::t!("incident.native.channel.denied"),
            Self::ChannelStopped { .. } => crate::t!("incident.native.channel.next"),
            Self::MovementSuspended { .. } => culprit_mssql::replication::movement_suspended_guidance(),
        }
    }
}

pub(super) fn channel_name(data: &NativeCounterSet) -> Option<&str> {
    let channel = data.properties.get("channel")?;
    let native_key = NativeIdentity::new(serde_json::to_string(channel).ok()?);
    (data.scope == MeasurementScope::Server && data.identity == native_key).then_some(channel)
}

fn stopped_thread(data: &NativeCounterSet, state: &str, key: &str, field: &str) -> Option<u32> {
    if !data.properties.get(state)?.eq_ignore_ascii_case("no") {
        return None;
    }
    u32::try_from(channel_gauge(data, key, field)?).ok().filter(|code| *code > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_incidents_and_recovery_use_the_same_local_movement_verdict() {
        let scope = ProviderIncidentSource::AvailabilityGroups;
        let source = CollectionDescription {
            target: crate::DatabaseIdentity::server(crate::engine_ids::MSSQL, "app", "fixture.invalid", 1433, None)
                .into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: crate::engine_ids::MSSQL,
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

fn channel_gauge(data: &NativeCounterSet, key: &str, field: &str) -> Option<u64> {
    let counter = data.counters.iter().find(|v| {
        v.key == key
            && v.native_name == field
            && v.native_object == "replication-channels"
            && v.unit == CounterUnit::Count
            && v.nature == CounterNature::Gauge
            && v.scope == MeasurementScope::Server
    })?;
    counter.value.integer()
}
