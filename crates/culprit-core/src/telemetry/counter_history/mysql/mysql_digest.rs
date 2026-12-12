//! Bind the host's authenticated statement-counter record to its native digest.
use super::super::CounterIncidentFrame;
use super::{CollectionDescription, DiagnosticOriginalRow, Result};
use crate::telemetry::StatementCounterEvidence as _;
use culprit_mysql_knowledge::digest_history::{DigestOriginal, MysqlDigestFrame};

impl<'a> DiagnosticOriginalRow<'a> {
    pub(in crate::telemetry::counter_history) fn recorded_digest(
        &self,
        source: &CollectionDescription,
    ) -> Option<DigestOriginal<'a>> {
        let op = self.record.operational()?;
        let crate::ObservationBody::StatementCounters(sample) = &op.body else { return None };
        (sample.fits_source_scope(source) && op.key == sample.key().ok()?).then_some(DigestOriginal {
            source: &op.source,
            sample,
            reference: self.reference,
        })
    }
}

impl CounterIncidentFrame {
    pub(in crate::telemetry::counter_history) fn from_digest_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        let Some(header) = source.observation.snapshot() else { return Ok(None) };
        let Some(context) = source.observation.snapshot_acquisition_context() else { return Ok(None) };
        let originals = rows.iter().filter_map(|row| row.recorded_digest(source));
        MysqlDigestFrame::from_capture(context, &header.sources, originals).map(|frame| Some(Self::MysqlDigests(frame)))
    }
}
