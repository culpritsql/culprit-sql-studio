//! Bind the host's authenticated statement-counter record to its native digest.
use super::super::CounterIncidentFrame;
use super::{CollectionDescription, DiagnosticOriginalRow, Result};
use crate::telemetry::StatementCounterEvidence as _;
use culprit_mysql_knowledge::digest_history::{DigestOriginal, MysqlDigestFrame};

fn recorded_digest<'a>(row: &DiagnosticOriginalRow<'a>, source: &CollectionDescription) -> Option<DigestOriginal<'a>> {
    let op = row.record.operational()?;
    let crate::ObservationBody::StatementCounters(sample) = &op.body else { return None };
    (sample.fits_source_scope(source) && op.key == sample.key().ok()?).then_some(DigestOriginal {
        source: &op.source,
        sample,
        reference: row.reference,
    })
}

pub(in crate::telemetry::counter_history) fn matches_after(
    regression: &culprit_mysql_knowledge::digest_history::MysqlDigestRegression,
    source: &CollectionDescription,
    record: &super::TelemetryRecord,
) -> bool {
    let row = DiagnosticOriginalRow { reference: &regression.end.reference, record };
    source
        .observation
        .snapshot_acquisition_context()
        .zip(recorded_digest(&row, source))
        .is_some_and(|(context, original)| regression.confirms_after(context, &original))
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
