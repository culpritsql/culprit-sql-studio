//! Pure canonical source/row binding for authenticated diagnostic revision captures.

use crate::evidence::NativeProjection;
use crate::telemetry::*;
use culprit_core::analysis::incident_history::{HistoryRevision, explain};
use culprit_evidence::original_projection::{OriginalProjection, references::ReferencedRows};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{error::Result, locate_error};
use culprit_protocol::reports::incident_history_report::{IncidentHistoryProvenance, IncidentHistoryReport};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, TelemetryStream};

pub fn revision(row: &ExportedRecord) -> Result<&DiagnosticRevision> {
    let TelemetryRecord::Operational(observation) = &row.record else { return Err(locate_error!(invalid())) };
    let crate::ObservationBody::DiagnosticRevision(revision) = &observation.body else {
        return Err(locate_error!(invalid()));
    };
    if observation.source != DIAGNOSTICS_SOURCE || observation.key != revision.id || !revision.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(revision)
}

pub fn from_original(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&ExportedRecord, u32)],
    read_complete: bool,
) -> Result<IncidentHistoryReport> {
    explain_revisions(&bind_original(source, original, rows, read_complete)?, read_complete)
}

type BoundRevision<'a> = (&'a DiagnosticRevision, DiagnosticEvidenceRef);

pub(super) fn explain_revisions(revisions: &[BoundRevision<'_>], read_complete: bool) -> Result<IncidentHistoryReport> {
    let selected = revisions
        .iter()
        .map(|(revision, reference)| HistoryRevision { revision, original: Some(reference) })
        .collect::<Vec<_>>();
    explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, read_complete)
}

fn qualified_header<'a>(
    source: &'a CollectionDescription,
    original: &DiagnosticCaptureRef,
) -> Result<&'a DiagnosticCaptureDescription> {
    let SourceObservation::Diagnostics(header) = &source.observation else { return Err(locate_error!(invalid())) };
    if !header.is_valid()
        || !original.is_valid()
        || source.source != DIAGNOSTICS_SOURCE
        || source.captured_range()?.scope_id != original.source_scope_id
    {
        return Err(locate_error!(invalid()));
    }
    Ok(header)
}

fn qualified_revision<'a>(
    header: &DiagnosticCaptureDescription,
    row: &'a ExportedRecord,
) -> Result<&'a DiagnosticRevision> {
    let revision = revision(row)?;
    if !header.accepts_scope(&revision.episode.scope) || revision.controller_version != header.controller_version {
        return Err(locate_error!(invalid()));
    }
    Ok(revision)
}

/// Canonical rows supplied by a journal or an archive can be sparse and out of order.
pub fn bind_original<'a>(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&'a ExportedRecord, u32)],
    read_complete: bool,
) -> Result<Vec<(&'a DiagnosticRevision, DiagnosticEvidenceRef)>> {
    let header = qualified_header(source, original)?;
    if rows.len() > header.records as usize || read_complete && rows.len() != header.records as usize {
        return Err(locate_error!(invalid()));
    }
    let mut positions = std::collections::BTreeSet::new();
    let mut entries = Vec::with_capacity(rows.len());
    for (row, ordinal) in rows {
        if row.capture != original.capture || !positions.insert(*ordinal) || *ordinal >= header.records {
            return Err(locate_error!(invalid()));
        }
        let revision = qualified_revision(header, row)?;
        let reference = DiagnosticEvidenceRef::from_export(source, &original.manifest_sha256, row, *ordinal)?;
        entries.push((revision, reference));
    }
    Ok(entries)
}

pub(super) fn retained(
    original: &dyn OriginalProjection<NativeProjection>,
) -> Result<ReferencedRows<'_, DiagnosticRevision>> {
    let header = qualified_header(original.source(), original.original())?;
    ReferencedRows::bind(original, TelemetryStream::OperationalSamples, header.records, |row| {
        qualified_revision(header, row)
    })
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}
