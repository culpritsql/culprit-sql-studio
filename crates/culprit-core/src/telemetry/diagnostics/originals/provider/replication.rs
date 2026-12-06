//! A current failure requires the native verdict and the identity of the resource that reported it.
use super::*;
mod gtids;
pub use culprit_mysql_knowledge::incidents::MysqlPurgedGtids;
pub use gtids::mysql_purged_gtids_from_observation;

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
                if row.source == culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE =>
            {
                let failure = culprit_mysql_knowledge::incidents::channel_failure(&point.measurements)?;
                Some(Self::ChannelStopped {
                    channel: failure.channel.to_owned(),
                    receiver: failure.receiver,
                    applier: failure.applier,
                })
            }
            _ => super::mssql::replication_incident_from_record(family, row),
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
            Self::ChannelStopped { .. } => culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE,
            Self::MovementSuspended { .. } => "availability-group-state",
        }
    }
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::SlotLost { slot, reason } => valid_key(slot) && reason.as_deref().is_none_or(valid_key),
            Self::ChannelStopped { channel, receiver, applier } => {
                culprit_mysql_knowledge::incidents::valid_channel_failure(channel, *receiver, *applier)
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
                culprit_mysql_knowledge::incidents::channel_failure_title(channel, *receiver, *applier)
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
            Self::ChannelStopped { receiver, applier, .. } => {
                culprit_mysql_knowledge::incidents::channel_failure_guidance(*receiver, *applier)
            }
            Self::MovementSuspended { .. } => crate::t!("incident.native.ag.next"),
        }
    }
}
