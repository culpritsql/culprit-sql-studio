//! A receiver reports its own source's refusal in the same channel snapshot.
//! A numeric binlog read error or a source warning from a different connection is insufficient.
use super::*;

pub struct MysqlPurgedGtids<'a> {
    channel: &'a str,
}

impl<'a> MysqlPurgedGtids<'a> {
    pub const PROPERTY: &'static str = "last_io_source_error";
    pub const SOURCE_ERROR: &'static str = "ER_SOURCE_HAS_PURGED_REQUIRED_GTIDS";

    pub fn from_observation(row: &'a ReplicationObservation) -> Option<Self> {
        let ReplicationFact::Native(point) = &row.fact else { return None };
        let data = &point.measurements;
        (row.source == "replication-channels"
            && data.properties.get(Self::PROPERTY)?.as_str() == Self::SOURCE_ERROR
            && point.is_valid()
            && channel_gauge(data, "auto-position", "auto_position") == Some(1)
            && matches!(stopped_thread(data, "io_running", "io-error-code", "last_io_errno"), Some(1236 | 13114)))
        .then_some(Self { channel: channel_name(data)? })
    }

    pub fn explanation(&self) -> String {
        let channel = if self.channel.is_empty() {
            crate::t!("incident.native.channel.default")
        } else {
            self.channel.to_owned()
        };
        crate::t!("incident.mysql.purged_gtids.receiver", channel = channel)
    }
    pub fn investigation(&self) -> String {
        crate::t!("incident.mysql.purged_gtids.investigate")
    }
}

impl ReplicationIncident {
    pub(in crate::telemetry::diagnostics::originals::provider) fn purged_gtid_subject(
        &self,
    ) -> Option<MysqlPurgedGtids<'_>> {
        match self {
            Self::ChannelStopped { receiver: Some(1236 | 13114), channel, .. } => Some(MysqlPurgedGtids { channel }),
            _ => None,
        }
    }

    pub(in crate::telemetry::diagnostics::originals::provider) fn receiver_verdict(
        &self,
        source: &CollectionDescription,
        row: &ReplicationObservation,
    ) -> Option<OriginalObservationVerdict> {
        self.purged_gtid_subject()?;
        let family = ProviderIncidentSource::classify(source)?;
        if family != ProviderIncidentSource::MysqlChannels
            || Self::from_record(family, source, row).as_ref() != Some(self)
        {
            return None;
        }
        MysqlPurgedGtids::from_observation(row).map(|_| OriginalObservationVerdict::MysqlSourcePurgedGtids)
    }
}
