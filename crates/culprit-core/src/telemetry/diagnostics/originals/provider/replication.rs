//! A current failure requires the native verdict and the identity of the resource that reported it.
use super::*;
mod gtids;
pub use gtids::MysqlPurgedGtids;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
pub enum ReplicationIncident {
    SlotLost { slot: String, reason: Option<String> },
    ChannelStopped { channel: String, receiver: Option<u32>, applier: Option<u32> },
    MovementSuspended { group: String, database: String, replica: String, reason: Option<String> },
}

impl ReplicationIncident {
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
            (
                ProviderIncidentSource::AvailabilityGroups,
                ReplicationFact::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::AvailabilityGroup(
                    point,
                ))),
            ) if row.source == "availability-group-state"
                && point.is_local == Some(true)
                && point.progress.is_suspended == Some(true) =>
            {
                Some(Self::MovementSuspended {
                    group: point.group_id.clone(),
                    database: point.group_database_id.clone(),
                    replica: point.replica_id.clone(),
                    reason: point.progress.native_suspend_reason.clone(),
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
            Self::MovementSuspended { .. } => "availability-group-state",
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
            Self::MovementSuspended { replica, reason: Some(reason), .. } => {
                crate::t!("incident.native.ag.reason", replica = replica, reason = reason)
            }
            Self::MovementSuspended { replica, .. } => crate::t!("incident.native.ag.suspended", replica = replica),
        }
    }
    pub(super) fn guidance(&self) -> String {
        match self {
            Self::SlotLost { .. } => crate::t!("incident.native.slot.next"),
            Self::ChannelStopped { applier: Some(1062), .. } => crate::t!("incident.native.channel.duplicate"),
            Self::ChannelStopped { applier: Some(1032), .. } => crate::t!("incident.native.channel.missing"),
            Self::ChannelStopped { receiver: Some(1045), .. } => crate::t!("incident.native.channel.denied"),
            Self::ChannelStopped { .. } => crate::t!("incident.native.channel.next"),
            Self::MovementSuspended { .. } => crate::t!("incident.native.ag.next"),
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
