//! A source answer needs a fresh result capture for this exact question and original.
//! Individual readers still prove their native payload, admissible rows and timing.
use crate::telemetry::source_read::{
    SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, invalid, receipts::verify_export,
};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SnapshotCaptureHeader, SourceObservation, TelemetryRecord,
};
use culprit_model::Result;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, source_read::SnapshotReceipts};

pub(in crate::telemetry::source_read) struct SourceReadSnapshot<'a> {
    pub receipts: SnapshotReceipts,
    pub records: u32,
    source: &'a CollectionDescription,
    rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
}

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn snapshot_result<'a>(
        &self,
        expected: SourceReadQuestion,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
    ) -> Result<SourceReadSnapshot<'a>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        // The canonical reader can retain a subset only for a native query selection.
        let declared = snapshot.records as usize;
        if self.question != expected
            || source.observation.source_read_question() != Some(expected)
            || !self.retains_result_rows()
            || rows.len() > declared
            || rows.len() < declared && !self.selects_result_rows()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let execution = SourceReadExecutionScope::from_context(expected, &header.execution)?;
        let basis_context = self
            .authorized_original_context(original_source, &execution)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !self.matches_original(original_source, original)
            || !source.partition_is_consistent()
            || header.focus_key != self.key()?
            || !capture.follows_native_read(self.target.engine(), &self.basis, &basis_context, &header.execution)
            || source.captured_range()?.scope_id != capture.source_scope_id
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let receipts = SnapshotReceipts {
            basis: self.basis.as_ref().clone(),
            basis_context,
            result: capture.clone(),
            result_context: header.execution.as_ref().clone(),
            source_state: snapshot.coverage_state()?,
        };
        Ok(SourceReadSnapshot { receipts, records: snapshot.records, source, rows })
    }
}

impl<'a> SourceReadSnapshot<'a> {
    /// Canonical validation reconstructs an export. Also verify the actual supplied envelope.
    fn record<'r>(&self, receipt: &DiagnosticEvidenceRef, row: &'r ExportedRecord) -> Result<&'r TelemetryRecord> {
        if !receipt.belongs_to(&self.receipts.result) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        verify_export(self.source, receipt, row)?;
        Ok(&row.record)
    }

    pub fn optional_record(&self) -> Result<Option<(&'a DiagnosticEvidenceRef, &'a TelemetryRecord)>> {
        match self.rows {
            [] => Ok(None),
            [(receipt, row)] if receipt.row_ordinal == 0 => Ok(Some((*receipt, self.record(receipt, row)?))),
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }

    pub fn optional_point(&self) -> Result<Option<(&'a DiagnosticEvidenceRef, &'a crate::Observation)>> {
        match self.optional_record()? {
            Some((receipt, TelemetryRecord::Operational(point))) => Ok(Some((receipt, point))),
            None => Ok(None),
            _ => Err(culprit_model::locate_error!(invalid())),
        }
    }

    pub fn single_point(&self) -> Result<(&'a DiagnosticEvidenceRef, &'a crate::Observation)> {
        self.optional_point()?.ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub fn points(&self) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a crate::Observation)>> + '_ {
        self.rows.iter().map(|&(receipt, row)| {
            let TelemetryRecord::Operational(point) = self.record(receipt, row)? else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            Ok((receipt, point))
        })
    }
}
