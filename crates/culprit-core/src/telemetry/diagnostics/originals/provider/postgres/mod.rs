//! Bind the PostgreSQL facts in the observation union to their native owner.
use super::EngineId;
use crate::ObservationBody;
use crate::facts::{EngineFact, PostgresFact};
use crate::telemetry::{CollectionDescription, DiagnosticOriginalRow, TelemetryRecord};
use culprit_postgres_knowledge::retention::cleanup::{CleanupCapture, CleanupRoster, CleanupRow, PostgresCleanupPin};

pub(super) const ENGINE: EngineId = culprit_portable_roster::engine_ids::POSTGRES;

fn cleanup_capture(source: &CollectionDescription) -> Option<CleanupCapture<'_>> {
    CleanupCapture::from_snapshot(&source.target.database()?.database, source.observation.snapshot()?)
}

pub(in crate::telemetry::diagnostics::originals) fn cleanup_row(record: &TelemetryRecord) -> Option<CleanupRow<'_>> {
    let TelemetryRecord::Operational(row) = record else { return None };
    let ObservationBody::Engine(EngineFact::Postgres(fact)) = &row.body else { return None };
    let source = &row.source;
    let key = &row.key;
    match fact {
        PostgresFact::RetentionCoverage(coverage) => Some(CleanupRow::Coverage { source, key, coverage }),
        PostgresFact::Retention(holder) => Some(CleanupRow::Holder { source, key, holder }),
        _ => None,
    }
}

pub(in crate::telemetry::diagnostics::originals) fn cleanup_roster<'a>(
    source: &'a CollectionDescription,
    rows: &[DiagnosticOriginalRow<'_>],
) -> Option<CleanupRoster<'a>> {
    cleanup_capture(source)?.qualify(rows.iter().map(|row| cleanup_row(row.record)))
}

pub(super) fn matches_cleanup_pin(
    source: &CollectionDescription,
    row: &TelemetryRecord,
    pin: &PostgresCleanupPin,
) -> bool {
    let (Some(capture), Some(row)) = (cleanup_capture(source), cleanup_row(row)) else { return false };
    capture.matches_pin(row, pin)
}
