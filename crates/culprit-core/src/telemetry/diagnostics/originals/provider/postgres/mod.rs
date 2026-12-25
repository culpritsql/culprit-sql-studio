//! Bind the PostgreSQL facts in the observation union to their native owner.
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_postgres_knowledge::retention::cleanup::{CleanupCapture, CleanupRow, RetentionRow, holder_database};

impl CollectionDescription {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_capture(&self) -> Option<CleanupCapture<'_>> {
        let snapshot = self.observation.snapshot()?;
        let database = holder_database(&self.target, &self.partition, &snapshot.dataset)?;
        CleanupCapture::from_snapshot(database, snapshot)
    }
}

impl TelemetryRecord {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_row(&self) -> Option<CleanupRow<'_>> {
        self.operational()?.retention_row()
    }
}
