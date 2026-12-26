//! A missing row or a newly configured channel cannot clear a previous native failure.
use super::{CollectionDescription, ProviderIncidentSource, TelemetryRecord, own};

impl ProviderIncidentSource {
    pub(in crate::telemetry) fn observes_healthy(
        self,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        if let TelemetryRecord::Replication(row) = record
            && !row.fits_source(header)
        {
            return false;
        }
        own::rules_of(&header.target.engine()).is_some_and(|rules| rules.is_over(self, header, record))
    }
}
