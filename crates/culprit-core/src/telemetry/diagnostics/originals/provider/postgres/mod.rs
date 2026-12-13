//! Bind the PostgreSQL facts in the observation union to their native owner.
use super::EngineId;
use crate::ObservationBody;
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::{CollectionDescription, TelemetryRecord};
use culprit_postgres_knowledge::retention::cleanup::{CleanupCapture, CleanupRow};

pub(super) const ENGINE: EngineId = culprit_portable_roster::engine_ids::POSTGRES;

impl CollectionDescription {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_capture(&self) -> Option<CleanupCapture<'_>> {
        CleanupCapture::from_snapshot(&self.target.database()?.database, self.observation.snapshot()?)
    }
}

impl TelemetryRecord {
    pub(in crate::telemetry::diagnostics::originals) fn cleanup_row(&self) -> Option<CleanupRow<'_>> {
        let row = self.operational()?;
        let ObservationBody::Engine(EngineFact::Postgres(fact)) = &row.body else { return None };
        let source = &row.source;
        let key = &row.key;
        match fact {
            PostgresFact::RetentionCoverage(coverage) => Some(CleanupRow::Coverage { source, key, coverage }),
            PostgresFact::Retention(holder) => Some(CleanupRow::Holder { source, key, holder }),
            _ => None,
        }
    }
}
