//! Authenticate the native receiver verdict against the same original row and incident.
use super::super::{CollectionDescription, ProviderIncident, ProviderIncidentSource, TelemetryRecord};
use crate::telemetry::{OriginalObservationVerdict, ReplicationFact, ReplicationObservation};
use culprit_mysql_knowledge::incidents::{MysqlIncidentFamily, MysqlPurgedGtids};

pub fn mysql_purged_gtids_from_observation(row: &ReplicationObservation) -> Option<MysqlPurgedGtids<'_>> {
    let ReplicationFact::Native(point) = &row.fact else { return None };
    MysqlPurgedGtids::from_replication_sample(&row.source, point)
}

impl ProviderIncident {
    pub(in crate::telemetry::diagnostics::originals::provider) fn receiver_verdict(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        row: &ReplicationObservation,
    ) -> Option<OriginalObservationVerdict> {
        let (family, _) = ProviderIncidentSource::classify(source)?;
        if family != ProviderIncidentSource::Mysql(MysqlIncidentFamily::Channels)
            || Self::from_record(family, source, record).as_ref() != Some(self)
        {
            return None;
        }
        mysql_purged_gtids_from_observation(row).map(|_| OriginalObservationVerdict::MysqlSourcePurgedGtids)
    }
}
