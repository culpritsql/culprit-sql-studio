//! Pure canonical source/row binding for authenticated diagnostic revision captures.

use crate::telemetry::*;
use culprit_core::analysis::incident_history::{HistoryRevision, explain};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{error::Result, locate_error};
use culprit_protocol::reports::incident_history_report::{IncidentHistoryProvenance, IncidentHistoryReport};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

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
    from_original_impl(source, original, rows, read_complete, None)
}

pub(crate) fn from_original_impl(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&ExportedRecord, u32)],
    read_complete: bool,
    roster: Option<&culprit_model::Roster>,
) -> Result<IncidentHistoryReport> {
    let revisions = bind_original(source, original, rows, read_complete)?;
    if let Some(roster) = roster {
        culprit_evidence::original_projection::admit_records_in(source, rows.iter().map(|(row, _)| *row), roster)?;
    }
    let selected = revisions
        .iter()
        .map(|(revision, reference)| HistoryRevision { revision, original: Some(reference) })
        .collect::<Vec<_>>();
    explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, read_complete)
}

/// Validate the same original selection as history replay, without preparing its presentation.
pub fn bind_original<'a>(
    source: &CollectionDescription,
    original: &DiagnosticCaptureRef,
    rows: &[(&'a ExportedRecord, u32)],
    read_complete: bool,
) -> Result<Vec<(&'a DiagnosticRevision, DiagnosticEvidenceRef)>> {
    let SourceObservation::Diagnostics(header) = &source.observation else { return Err(locate_error!(invalid())) };
    if !header.is_valid()
        || !original.is_valid()
        || source.source != DIAGNOSTICS_SOURCE
        || source.captured_range()?.scope_id != original.source_scope_id
        || rows.len() > header.records as usize
        || read_complete && rows.len() != header.records as usize
    {
        return Err(locate_error!(invalid()));
    }
    let mut positions = std::collections::BTreeSet::new();
    let mut entries = Vec::new();
    for (row, ordinal) in rows {
        let revision = revision(row)?;
        if row.capture != original.capture
            || !positions.insert(*ordinal)
            || *ordinal >= header.records
            || !header.accepts_scope(&revision.episode.scope)
            || revision.controller_version != header.controller_version
            || ExportedRecord::new(source, &original.capture, row.record.clone())? != **row
        {
            return Err(locate_error!(invalid()));
        }
        let reference = DiagnosticEvidenceRef::from_export(source, &original.manifest_sha256, row, *ordinal)?;
        entries.push((revision, reference));
    }
    Ok(entries)
}

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}
