//! Authenticate the native receiver verdict against the same original row and incident.
use super::{
    CollectionDescription, MysqlPurgedGtids, ProviderIncidentSource, ReplicationFact, ReplicationIncident,
    ReplicationObservation,
};
use crate::telemetry::diagnostics::originals;
use crate::telemetry::diagnostics::originals::provider;
use crate::telemetry::{OriginalObservationVerdict, diagnostics};

pub fn mysql_purged_gtids_from_observation(row: &ReplicationObservation) -> Option<MysqlPurgedGtids<'_>> {
    let ReplicationFact::Native(point) = &row.fact else { return None };
    if row.source != culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE || !point.is_valid() {
        return None;
    }
    MysqlPurgedGtids::from_channel(&point.measurements)
}

impl ReplicationIncident {
    pub(in crate::telemetry::diagnostics::originals::provider) fn purged_gtid_subject(
        &self,
    ) -> Option<MysqlPurgedGtids<'_>> {
        match self {
            Self::ChannelStopped { receiver, channel, .. } => MysqlPurgedGtids::for_receiver(channel, *receiver),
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
        mysql_purged_gtids_from_observation(row).map(|_| OriginalObservationVerdict::MysqlSourcePurgedGtids)
    }
}
