//! A missing row or a newly configured channel cannot clear a previous native failure.
use super::{CollectionDescription, ProviderIncidentSource, TelemetryRecord, own};
use culprit_model::Result;
use culprit_protocol::{capture_digest, diagnostic_revision::WorkRow};
use serde::Serialize;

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

    pub(in crate::telemetry) fn work(
        self,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<(Result<String>, WorkRow)> {
        let (work, says) = own::rules_of(&header.target.engine())?.work(self, header, record)?;
        Some((self.work_digest(&work), says))
    }

    /// The same for a failure and for the rows that show a good run or the work itself.
    pub(in crate::telemetry::diagnostics::originals) fn work_digest(self, work: &[impl Serialize]) -> Result<String> {
        capture_digest(&("diagnostic-failed-run-v1", self, work))
    }
}
