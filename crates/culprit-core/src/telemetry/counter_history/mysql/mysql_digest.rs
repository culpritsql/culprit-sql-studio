//! Bind the host's authenticated statement-counter record to its native digest.
use super::super::{CounterHistorySource, CounterIncidentFrame};
use super::{CollectionDescription, DiagnosticOriginalRow, Result};
use crate::telemetry::StatementCounterEvidence as _;
use culprit_mysql_knowledge::digest_history::{DigestOriginal, MysqlDigestFrame, MysqlDigestRegression};

fn recorded_digest<'a>(row: &DiagnosticOriginalRow<'a>, source: &CollectionDescription) -> Option<DigestOriginal<'a>> {
    let op = row.record.operational()?;
    let crate::ObservationBody::StatementCounters(sample) = &op.body else { return None };
    (sample.fits_source_scope(source) && op.key == sample.key().ok()?).then_some(DigestOriginal {
        source: &op.source,
        sample,
        reference: row.reference,
    })
}

impl CollectionDescription {
    pub(in crate::telemetry::counter_history) fn confirms_digest(
        &self,
        regression: &MysqlDigestRegression,
        record: &super::TelemetryRecord,
    ) -> bool {
        if CounterHistorySource::for_capture(self) != Some(CounterHistorySource::MysqlDigests) {
            return false;
        }
        let row = DiagnosticOriginalRow { reference: &regression.end.reference, record };
        self.observation
            .snapshot_acquisition_context()
            .zip(recorded_digest(&row, self))
            .is_some_and(|(context, original)| regression.confirms_after(context, &original))
    }
}

impl CounterIncidentFrame {
    pub(in crate::telemetry::counter_history) fn from_digest_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        let Some(header) = source.observation.snapshot() else { return Ok(None) };
        let Some(context) = source.observation.snapshot_acquisition_context() else { return Ok(None) };
        let originals = rows.iter().filter_map(|row| recorded_digest(row, source));
        MysqlDigestFrame::from_capture(context, &header.sources, originals).map(|frame| Some(Self::MysqlDigests(frame)))
    }
}
