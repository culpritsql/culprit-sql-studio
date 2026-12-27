//! Pure canonical source/row binding for authenticated diagnostic revision captures.

use crate::evidence::NativeProjection;
use crate::telemetry::*;
use culprit_checks::views::incident_history::{HistoryRevision, explain};
use culprit_evidence::original_projection::{
    references::ReferencedRows,
    revisions::{bind_exported_revisions, imported_revision as unpack_imported_revision, retained_revisions},
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{error::Result, locate_error};
use culprit_protocol::reports::incident_history_report::{IncidentHistoryProvenance, IncidentHistoryReport};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use std::collections::BTreeSet;

/// Unverified JSONL retains no batch, manifest or current owner authority.
pub fn imported_revision(row: ExportedRecord) -> Result<Box<DiagnosticRevision>> {
    unpack_imported_revision(row, |record| {
        let TelemetryRecord::Operational(point) = record else { return None };
        let crate::ObservationBody::DiagnosticRevision(revision) = point.body else { return None };
        (point.source == DIAGNOSTICS_SOURCE && point.key == revision.id).then_some(revision)
    })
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
    let mut report = explain_revisions(revisions.entries(), revisions.is_read_complete())?;
    say_what_is_missing(source, &mut report)?;
    Ok(report)
}

/// An incident that didn't take its step has no revision here. Without this, a reader would take the rest for
/// everything.
pub(super) fn say_what_is_missing(source: &CollectionDescription, report: &mut IncidentHistoryReport) -> Result<()> {
    let missing = qualified_header(source)?.refusals.iter().filter_map(culprit_checks::following::missing_step);
    // The same is true of many incidents after a storm, and once is enough.
    report.limitations.extend(missing.map(|missing| missing.render()).collect::<BTreeSet<_>>());
    Ok(())
}

/// The answers about this sample say it too. Its history has the kind and the rule.
pub(super) fn misses_an_incident(source: &CollectionDescription) -> bool {
    let SourceObservation::Diagnostics(header) = &source.observation else { return false };
    header.refusals.iter().any(|refusal| refusal.missed_incident().is_some())
}

type BoundRevision<'a> = (&'a DiagnosticRevision, DiagnosticEvidenceRef);

pub(super) fn explain_revisions(revisions: &[BoundRevision<'_>], read_complete: bool) -> Result<IncidentHistoryReport> {
    let selected = revisions
        .iter()
        .map(|(revision, reference)| HistoryRevision { revision, original: Some(reference) })
        .collect::<Vec<_>>();
    explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, read_complete)
}

pub(crate) fn qualified_header(source: &CollectionDescription) -> Result<&DiagnosticCaptureDescription> {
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
    bind_exported_revisions(source, original, header.records, rows, read_complete, revision)
}

pub(super) fn retained<'a>(original: &'a NativeProjection<'a>) -> Result<ReferencedRows<'a, DiagnosticRevision>> {
    let header = qualified_header(original.source())?;
    retained_revisions(original, header.records, revision)
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}
