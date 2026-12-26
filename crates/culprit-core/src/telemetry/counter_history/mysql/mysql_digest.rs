//! Bind the host's authenticated statement-counter record to its native digest.
use super::super::CounterIncidentFrame;
use super::{CollectionDescription, DiagnosticOriginalRow, Result};
use crate::telemetry::SourceObservation;
use culprit_mysql_knowledge::digest_history::{DigestOriginal, MysqlDigestFrame, MysqlDigestRegression};

fn recorded_digests<'a>(
    row: &DiagnosticOriginalRow<'a>,
    source: &CollectionDescription,
) -> impl Iterator<Item = DigestOriginal<'a>> {
    let listed = row.record.operational().and_then(|record| SourceObservation::listed_statements(source, record));
    listed.into_iter().flatten().map(move |point| DigestOriginal::new(&point, row.reference))
}

impl CollectionDescription {
    pub(in crate::telemetry::counter_history) fn confirms_digest(
        &self,
        regression: &MysqlDigestRegression,
        record: &super::TelemetryRecord,
    ) -> bool {
        let row = DiagnosticOriginalRow { reference: &regression.end.reference, record };
        let Some(context) = self.observation.snapshot_acquisition_context() else { return false };
        recorded_digests(&row, self).any(|digest| regression.confirms_after(context, &digest))
    }
}

impl CounterIncidentFrame {
    pub(in crate::telemetry::counter_history) fn from_digest_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        let Some(header) = source.observation.snapshot() else { return Ok(None) };
        let Some(context) = source.observation.snapshot_acquisition_context() else { return Ok(None) };
        let originals = rows.iter().flat_map(|row| recorded_digests(row, source));
        MysqlDigestFrame::from_capture(context, &header.sources, originals)
            .map(|frame| Some(Self::MysqlDigests(Box::new(frame))))
    }
}
