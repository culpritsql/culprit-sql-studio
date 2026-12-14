use crate::facts::CleanupObservation;
use crate::telemetry::CollectionDescription;
use culprit_model::Result;
use culprit_mssql::operations::reads::cleanup::{CleanupPoint, RetainedCleanup};

impl CollectionDescription {
    pub(in crate::retained_synthesis) fn retained_cleanup<'a>(
        &self,
        rows: impl Iterator<Item = &'a crate::Observation>,
    ) -> Result<RetainedCleanup<'a>> {
        let snapshot = self.observation.snapshot().ok_or_else(super::invalid)?;
        RetainedCleanup::from_snapshot(
            &self.target,
            &self.partition,
            snapshot,
            rows.map(|row| (row.source.as_str(), row.retained_cleanup_point())),
        )
    }
}

impl crate::Observation {
    pub(in crate::retained_synthesis) fn retained_cleanup_point(&self) -> Option<CleanupPoint<'_>> {
        match self.body.cleanup_observation() {
            Some(CleanupObservation::Horizon(row)) => Some(CleanupPoint::Horizon(row)),
            Some(CleanupObservation::VersionStore(_)) => Some(CleanupPoint::Persistent),
            _ => {
                let crate::ObservationBody::CounterSample(sample) = &self.body else { return None };
                CleanupPoint::from_gauge(&self.observed_sample(), sample)
            }
        }
    }
}
