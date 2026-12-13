//! Bind verified operational rows to PostgreSQL counters and require the adjacent source read.
use super::{postgres_error_history_source, postgres_error_predecessor};
use crate::{
    ObservationBody,
    telemetry::{CollectionDescription, DiagnosticOriginalRow, TelemetryRecord},
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::replication_errors::PostgresErrorInterval;
use culprit_postgres_knowledge::replication_errors::{PostgresErrorReadings, PostgresErrorRow};
use culprit_protocol::DiagnosticEvidenceRef;

fn counter_row<'a>(reference: &'a DiagnosticEvidenceRef, record: &'a TelemetryRecord) -> Option<PostgresErrorRow<'a>> {
    let observation = record.operational()?;
    let ObservationBody::CounterSet(counters) = &observation.body else { return None };
    Some(PostgresErrorRow { sample: observation.observed_sample(), counters, reference })
}

#[derive(Clone, Debug)]
pub struct PostgresErrorFrame {
    source: CollectionDescription,
    readings: PostgresErrorReadings,
}

impl PostgresErrorFrame {
    pub(crate) fn from_verified(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        if !postgres_error_history_source(source) {
            return Ok(None);
        }
        let Some((database, header)) = source.target.database().zip(source.observation.snapshot()) else {
            return Ok(None);
        };
        let counters = rows.iter().filter_map(|row| counter_row(row.reference, row.record));
        let readings = PostgresErrorReadings::from_samples(database, header, counters)?;
        Ok(Some(Self { source: source.clone(), readings }))
    }

    fn follows(&self, before: &Self) -> Result<bool> {
        Ok(postgres_error_predecessor(&self.source, [(0, &before.source)])? == Some(0))
    }

    pub fn changes_since(&self, before: &Self) -> Result<Vec<PostgresErrorInterval>> {
        if !self.follows(before)? {
            return Ok(Vec::new());
        }
        Ok(self.readings.changes_since(&before.readings))
    }

    pub fn authenticates(&self, before: &Self, interval: &PostgresErrorInterval) -> Result<bool> {
        Ok(self.readings.matches_endpoints(&before.readings, interval) && self.follows(before)?)
    }

    pub(in crate::telemetry) fn contains_after(&self, interval: &PostgresErrorInterval) -> bool {
        self.readings.contains_after(interval)
    }

    pub(in crate::telemetry) fn matches_after(
        interval: &PostgresErrorInterval,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        let Some((database, header)) = source.target.database().zip(source.observation.snapshot()) else {
            return false;
        };
        postgres_error_history_source(source)
            && counter_row(&interval.after.reference, record)
                .is_some_and(|row| interval.matches_sample(database, header, &row))
    }
}
