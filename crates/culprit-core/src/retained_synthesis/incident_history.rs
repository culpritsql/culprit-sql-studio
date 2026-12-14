//! Pure canonical source/row binding for authenticated diagnostic revision captures.

use crate::evidence::NativeProjection;
use crate::telemetry::*;
use culprit_checks::views::incident_history::{HistoryRevision, explain};
use culprit_evidence::original_projection::{OriginalProjection, references::ReferencedRows};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{error::Result, locate_error};
use culprit_protocol::reports::incident_history_report::{IncidentHistoryProvenance, IncidentHistoryReport};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, TelemetryStream};

/// Unverified JSONL retains no batch, manifest or current owner authority.
pub fn imported_revision(row: ExportedRecord) -> Result<Box<DiagnosticRevision>> {
    if !row.capture.is_valid()
        || row.batch_id != culprit_protocol::batch_id(&row.capture.observation_id, TelemetryStream::OperationalSamples)?
        || !row.record_id.as_deref().is_some_and(culprit_model::valid_digest)
        || !row.record.is_valid()
    {
        return Err(locate_error!(invalid()));
    }
    let TelemetryRecord::Operational(point) = row.record else { return Err(locate_error!(invalid())) };
    let crate::ObservationBody::DiagnosticRevision(revision) = point.body else { return Err(locate_error!(invalid())) };
    if point.source != DIAGNOSTICS_SOURCE || point.key != revision.id {
        return Err(locate_error!(invalid()));
    }
    Ok(revision)
}

/// Canonical export has already checked the controller, scope, timestamp and native key.
fn revision(row: &ExportedRecord) -> Result<&DiagnosticRevision> {
    let TelemetryRecord::Operational(point) = &row.record else { return Err(locate_error!(invalid())) };
    let crate::ObservationBody::DiagnosticRevision(revision) = &point.body else {
        return Err(locate_error!(invalid()));
    };
    Ok(revision)
}

pub fn from_original(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&ExportedRecord, u32)],
    read_complete: bool,
) -> Result<IncidentHistoryReport> {
    let revisions = bind_original(source, original, rows, read_complete)?;
    explain_revisions(revisions.entries(), revisions.is_read_complete())
}

type BoundRevision<'a> = (&'a DiagnosticRevision, DiagnosticEvidenceRef);

pub(super) fn explain_revisions(revisions: &[BoundRevision<'_>], read_complete: bool) -> Result<IncidentHistoryReport> {
    let selected = revisions
        .iter()
        .map(|(revision, reference)| HistoryRevision { revision, original: Some(reference) })
        .collect::<Vec<_>>();
    explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, read_complete)
}

fn qualified_header(source: &CollectionDescription) -> Result<&DiagnosticCaptureDescription> {
    let SourceObservation::Diagnostics(header) = &source.observation else { return Err(locate_error!(invalid())) };
    if !header.is_valid() || source.source != DIAGNOSTICS_SOURCE {
        return Err(locate_error!(invalid()));
    }
    Ok(header)
}

/// Canonical rows supplied by a journal or an archive can be sparse and out of order.
pub(crate) fn bind_original<'a>(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&'a ExportedRecord, u32)],
    read_complete: bool,
) -> Result<ReferencedRows<'a, DiagnosticRevision>> {
    let header = qualified_header(source)?;
    let population = culprit_protocol::captured_snapshot::CapturedStreamRows {
        stream: TelemetryStream::OperationalSamples,
        rows: header.records,
    };
    ReferencedRows::from_exports(source, original, population, rows, read_complete, revision)
}

pub(super) fn retained(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<ReferencedRows<'_, DiagnosticRevision>> {
    let header = qualified_header(original.source())?;
    ReferencedRows::bind(original, TelemetryStream::OperationalSamples, header.records, revision)
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}
