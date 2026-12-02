//! Pure canonical source/row binding for authenticated diagnostic revision captures.
use culprit_checks::incident_history::{HistoryRevision, explain};
use culprit_core::{IncidentHistoryProvenance, IncidentHistoryReport, Result, locate_error, telemetry::*};

pub fn revision(row: &ExportedRecord) -> Result<&DiagnosticRevision> {
    let TelemetryRecord::Operational(observation) = &row.record else { return Err(locate_error!(invalid())) };
    let culprit_core::ObservationBody::DiagnosticRevision(revision) = &observation.body else {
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
    let mut references = Vec::new();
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
        references.push(DiagnosticEvidenceRef::from_export(source, &original.manifest_sha256, row, *ordinal)?);
        entries.push(revision);
    }
    let selected = entries
        .iter()
        .zip(&references)
        .map(|(revision, original)| HistoryRevision { revision, original: Some(original) })
        .collect::<Vec<_>>();
    explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, read_complete)
}

fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}
