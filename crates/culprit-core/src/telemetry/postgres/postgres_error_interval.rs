//! Bind confirmed PostgreSQL statistics to the native intervals and their original receipts.
use crate::{
    ObservationBody,
    telemetry::{
        CollectionDescription, CounterIncidentFrame, CounterIncidentInterval, DiagnosticOriginalEvidence,
        DiagnosticOriginalRow, DiagnosticSignal, PostgresErrorFrame, StateSnapshotDescription, TelemetryRecord,
    },
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::replication_errors::{PostgresErrorInterval, PostgresErrorReadings, PostgresErrorRow};
use culprit_protocol::DiagnosticEvidenceRef;

fn counter_row<'a>(reference: &'a DiagnosticEvidenceRef, record: &'a TelemetryRecord) -> Option<PostgresErrorRow<'a>> {
    let observation = record.operational()?;
    let ObservationBody::CounterSet(counters) = &observation.body else { return None };
    Some(PostgresErrorRow { sample: observation.observed_sample(), counters, reference })
}

impl CollectionDescription {
    pub(in crate::telemetry) fn postgres_error_readings(
        &self,
        header: &StateSnapshotDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<PostgresErrorReadings>> {
        let Some(database) = self.target.database() else { return Ok(None) };
        let counters = rows.iter().filter_map(|row| counter_row(row.reference, row.record));
        PostgresErrorReadings::from_samples(database, header, counters).map(Some)
    }

    pub(in crate::telemetry) fn confirms_postgres_error(
        &self,
        interval: &PostgresErrorInterval,
        record: &TelemetryRecord,
    ) -> bool {
        let Some((database, header)) = self.target.database().zip(self.observation.snapshot()) else {
            return false;
        };
        counter_row(&interval.after.reference, record)
            .is_some_and(|row| interval.matches_sample(database, header, &row))
    }
}

impl DiagnosticOriginalEvidence {
    pub fn postgres_error_frame(&self) -> Option<&PostgresErrorFrame> {
        match self.counter_frame()? {
            CounterIncidentFrame::Postgres(frame) => Some(frame),
            _ => None,
        }
    }
}

impl DiagnosticSignal {
    pub fn postgres_error_interval(&self) -> Option<&PostgresErrorInterval> {
        match self.counter_interval()? {
            CounterIncidentInterval::Postgres(interval) => Some(interval),
            _ => None,
        }
    }
}
