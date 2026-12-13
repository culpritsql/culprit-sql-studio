use crate::facts::CleanupObservation;
use culprit_mssql::operations::reads::{
    cleanup::{CleanupFamily, CleanupPoint, RetainedCleanup},
    version_store,
};

impl crate::Observation {
    pub(in crate::retained_synthesis) fn record_cleanup<'a>(
        &'a self,
        capture: &mut RetainedCleanup<'a>,
    ) -> culprit_model::Result<()> {
        let sample = match self.body.cleanup_observation() {
            Some(CleanupObservation::Horizon(row)) => Some(CleanupPoint::Horizon(row)),
            Some(CleanupObservation::VersionStore(_)) => Some(CleanupPoint::Persistent),
            _ => self.retained_version_store_bytes().map(CleanupPoint::Tempdb),
        };
        capture.record(&self.source, sample)
    }

    pub(in crate::retained_synthesis) fn retained_version_store_bytes(&self) -> Option<f64> {
        let crate::ObservationBody::CounterSample(sample) = &self.body else { return None };
        if self.source != CleanupFamily::Tempdb.source().name
            || self.key != sample.key
            || self.scope != sample.scope
            || self.identity.is_some()
            || self.window.is_some()
            || self.coverage.is_some()
        {
            return None;
        }
        version_store::bytes(sample)
    }
}
