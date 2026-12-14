//! A source answer needs a fresh result capture for this exact question and original.
//! Individual readers still prove their native payload, admissible rows and timing.
use crate::telemetry::source_read::{
    SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, invalid, receipts::verify_export,
};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SnapshotCaptureHeader, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_model::Result;
use culprit_protocol::source_read::ReadQuestion;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, SourceReadHeader, source_read::SnapshotReceipts};

pub(in crate::telemetry::source_read) struct SourceReadSnapshot<'a> {
    pub receipts: SnapshotReceipts,
    pub records: u32,
    pub source: &'a CollectionDescription,
    rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
}

impl CollectionDescription {
    /// A native point is only meaningful in its own snapshot. Require the complete header
    /// proof here so standalone checks and canonical replay use the same target and clocks.
    pub(crate) fn bound_read_snapshot(
        &self,
        expected: SourceReadQuestion,
    ) -> Option<(&StateSnapshotDescription, &SourceReadHeader)> {
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &self.observation
        else {
            return None;
        };
        (expected.accepts_dataset(snapshot.dataset)
            && self.observation.source_read_question() == Some(expected)
            && self.partition_is_consistent())
        .then_some((snapshot, header))
    }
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
        let context = source.observation.execution_context().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let execution = SourceReadExecutionScope::from_context(expected, context)?;
        let basis_context = self
            .authorized_original_context(original_source, &execution)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if self.question != expected || !self.matches_original(original_source, original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.response_snapshot(basis_context, source, capture, rows, true)
    }

    /// The caller has either authenticated the trigger for issuance or is checking
    /// an existing answer against independently reopened response rows. This step
    /// establishes only the response, never authority to issue a new answer.
    pub(in crate::telemetry::source_read) fn response_snapshot<'a>(
        &self,
        basis_context: culprit_protocol::NativeReadContext,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
        complete: bool,
    ) -> Result<SourceReadSnapshot<'a>> {
        let (snapshot, header) =
            source.bound_read_snapshot(self.question).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let declared = snapshot.records as usize;
        if !self.retains_result_rows()
            || rows.len() > declared
            || complete && rows.len() < declared && !self.selects_result_rows()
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
    /// Only incomplete archive reads can omit a declared singleton.
    pub fn missing_singleton(&self) -> bool {
        self.records == 1 && self.rows.is_empty()
    }

    /// Canonical validation reconstructs an export. Also verify the actual supplied envelope.
    /// Re-export binds each native point to this source before interpretation.
    fn record<'r>(&self, receipt: &DiagnosticEvidenceRef, row: &'r ExportedRecord) -> Result<&'r TelemetryRecord> {
        if !receipt.belongs_to(&self.receipts.result) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        verify_export(self.source, receipt, row)?;
        Ok(&row.record)
    }

    pub fn optional_record(&self) -> Result<Option<(&'a DiagnosticEvidenceRef, &'a TelemetryRecord)>> {
        match self.rows {
            [] if self.records == 0 => Ok(None),
            [(receipt, row)] if self.records == 1 && receipt.row_ordinal == 0 => {
                Ok(Some((*receipt, self.record(receipt, row)?)))
            }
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
