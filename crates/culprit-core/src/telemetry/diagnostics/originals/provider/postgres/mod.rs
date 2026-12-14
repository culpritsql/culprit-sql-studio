//! Bind the PostgreSQL facts in the observation union to their native owner.
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_postgres_knowledge::retention::cleanup::{CleanupCapture, CleanupRow};

impl CollectionDescription {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_capture(&self) -> Option<CleanupCapture<'_>> {
        CleanupCapture::from_snapshot(&self.target.database()?.database, self.observation.snapshot()?)
    }
}

impl TelemetryRecord {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_row(&self) -> Option<CleanupRow<'_>> {
        self.operational()?.retention_row()
    }
}
