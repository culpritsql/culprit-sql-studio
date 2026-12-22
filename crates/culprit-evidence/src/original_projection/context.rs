//! Carry original receipts, recovery accounting, and explicit gaps into retained analysis.
use super::{OriginalProjection, admit_records_in, validate_native_records};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{Result, Roster};
use culprit_protocol::collected_analysis::CollectedResourceAnalysis;
use culprit_protocol::{CollectedAnalysisRecord, CollectedEvidenceContext, ExportedRecord, RangeDomain};

pub type Context<D> = CollectedEvidenceContext<<D as RangeDomain>::Source, ExportedRecord<<D as EvidenceDomain>::Row>>;

/// Use the same verified original for context and native interpretation. A read gap stays in the context
/// even if the native projection has no rows to report.
pub fn verified_in<'a, D: EvidenceDomain>(
    capture: &'a EvidenceCapture<D>,
    roster: &Roster,
) -> Result<(Context<D>, OriginalProjection<'a, D::Row>)> {
    let original = capture.verified_original()?;
    let records = || original.records().iter().map(|record| record.row());
    validate_native_records(original.source(), records())?;
    admit_records_in(original.source(), records(), roster)?;
    Ok((from_capture(capture), original))
}

impl<D: EvidenceDomain> EvidenceCapture<D> {
    /// Attach the native interpretation without copying its input into the report.
    /// This preserves the complete original record order and any read gaps.
    pub fn with_report<Report>(
        &self,
        report: Report,
    ) -> CollectedResourceAnalysis<D::Source, ExportedRecord<D::Row>, Report> {
        CollectedResourceAnalysis { context: from_capture(self), report }
    }
}

pub fn from_capture<D: EvidenceDomain>(capture: &EvidenceCapture<D>) -> Context<D> {
    CollectedEvidenceContext {
        range_id: capture.range_id().into(),
        recovery_manifest_sha256: capture.recovery_manifest_sha256().into(),
        capture_manifest_sha256: capture.capture_manifest_sha256().into(),
        source: capture.source().clone(),
        capture: capture.capture().clone(),
        collected_from: capture.collected_from().into(),
        collected_until: capture.collected_until().into(),
        selected_streams: capture.families().iter().map(|family| family.stream()).collect(),
        read_gaps: capture.gaps().to_vec(),
        metrics: capture.metrics().clone(),
        records: capture
            .records()
            .iter()
            .map(|record| CollectedAnalysisRecord {
                batch_id: record.batch_id().into(),
                row_ordinal: record.row_ordinal(),
                native_payload_sha256: record.native_payload_sha256().into(),
                row: record.row().clone(),
            })
            .collect(),
    }
}
