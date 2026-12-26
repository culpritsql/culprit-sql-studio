//! Native diagnostic eligibility and focus are decided against the authenticated original.
use super::{
    BuiltinCaptureFiles, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, DiagnosticOriginalCondition, DiagnosticSourceKind,
    Error, FocusedAnalysis, Result, SnapshotDataset, SourceObservation, SourceReadFocus, StateSnapshotDescription,
    TelemetryRecord, diagnostic_original_source_kind,
};
use culprit_model::error_detail::OutboxProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCapturePolicy;
use culprit_protocol::{CollectionTarget, ReferenceCoverage};

fn integrity() -> Error {
    OutboxProblem::Integrity.error()
}

/// The collector and offline analysis select the same route from the authenticated question.
/// Only the focused interpreter receives a borrowed intent. The other routes cannot silently reuse it.
pub(crate) enum DiagnosticRoute<'a> {
    Activity,
    Original(DiagnosticSourceKind),
    RecordedExecution,
    SourceRead,
    Focused(FocusedAnalysis<'a>, Option<&'a DiagnosticInvestigationIntent>),
}

pub(crate) fn diagnostic_route<'a>(
    source: &'a CollectionDescription,
    investigation: Option<&'a DiagnosticInvestigationLineage>,
) -> Result<Option<DiagnosticRoute<'a>>> {
    use DiagnosticRoute::*;
    let intent = investigation_intent(source, investigation)?;
    if let Some(kind) = diagnostic_original_source_kind(source) {
        return Ok(intent.is_none().then_some(Original(kind)));
    }
    let database = matches!(source.target, CollectionTarget::Database(_));
    if matches!(intent.map(|intent| &intent.focus), Some(DiagnosticFocus::RecordedExecution { .. })) {
        return Ok(database.then_some(RecordedExecution));
    }
    if matches!(source.observation, SourceObservation::Activity { header: None, scope: None, .. }) {
        return Ok((database && intent.is_none()).then_some(Activity));
    }
    // A shared worker read is bound by the exact target, member, epoch and question above.
    if source.observation.is_source_read_result() {
        let requested = matches!(intent.map(|intent| &intent.focus), Some(DiagnosticFocus::SourceRead { .. }));
        return Ok((requested && source.observation.covers_request()).then_some(SourceRead));
    }
    Ok(source
        .focused_analysis()
        .filter(|analysis| analysis.admits(&source.target, intent))
        .map(|analysis| Focused(analysis, intent)))
}

pub fn eligible_source(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<bool> {
    Ok(diagnostic_route(source, investigation)?.is_some())
}

/// Query history also needs complete canonical identity coverage. A SQL body may be unavailable.
pub fn eligible_manifest(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
    references: &ReferenceCoverage,
) -> Result<bool> {
    Ok(match diagnostic_route(source, investigation)? {
        None => false,
        Some(DiagnosticRoute::Original(DiagnosticSourceKind::QueryHistory)) => {
            references.is_valid() && references.complete
        }
        Some(_) => true,
    })
}

/// Cached prerequisites retain immutable evidence only. They never recreate pending analysis obligations.
pub fn evidence_cache_source(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<bool> {
    if let SourceObservation::Diagnostics(header) = &source.observation {
        return Ok(source.source == DIAGNOSTICS_SOURCE
            && header.controller_version == DIAGNOSTIC_CONTROLLER_VERSION
            && source.partition_is_consistent()
            && source.observation.covers_request()
            && investigation.is_none());
    }
    if source.page_wait_targets().is_some() {
        return Ok(source.partition_is_consistent()
            && source.observation.covers_request()
            && (investigation.is_none() || eligible_source(source, investigation)?));
    }
    if shared_owner_source(source) {
        return Ok(investigation.is_none());
    }
    eligible_source(source, investigation)
}

pub fn investigation_intent<'a>(
    source: &CollectionDescription,
    investigation: Option<&'a DiagnosticInvestigationLineage>,
) -> Result<Option<&'a DiagnosticInvestigationIntent>> {
    investigation
        .map(|lineage| lineage.intent_for_source(source))
        .transpose()
        .map_err(|_| locate_error!(integrity(), "outbox.investigation.lineage_matches_source"))
}

pub fn shared_owner_source(source: &CollectionDescription) -> bool {
    matches!(
        (&source.target, &source.observation),
        (
            CollectionTarget::Shared(resource),
            SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription { dataset: SnapshotDataset::Operational, .. },
                header: None,
                scope: None,
            }
        ) if source.partition.epoch_for_member(resource).is_some()
    )
}

/// The result selection comes from authenticated intent lineage, never a dataset or source-name guess.
pub fn source_read_result_focus<'a>(
    source: &CollectionDescription,
    investigation: Option<&'a DiagnosticInvestigationLineage>,
) -> Result<Option<&'a SourceReadFocus>> {
    if !source.observation.is_source_read_result() {
        return Ok(None);
    }
    let intent = investigation_intent(source, investigation)?
        .ok_or_else(|| locate_error!(integrity(), "outbox.source_read.intent_present"))?;
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
        return Err(locate_error!(integrity(), "outbox.source_read.focus_variant"));
    };
    Ok(Some(focus.as_ref()))
}

/// Such a capture has every query, statement and plan of its interval, which can be many megabytes. A diagnosis can only
/// need the row of a failed query again, so it takes no other row back from the archive. The incident of a statement that
/// needed much of an hour is decided while the capture is still here, and it asks nothing about its rows later.
pub fn takes_back_incident_rows_only(source: &CollectionDescription) -> bool {
    let kind = diagnostic_original_source_kind(source);
    matches!(kind, Some(DiagnosticSourceKind::QueryHistory | DiagnosticSourceKind::StatementCounters))
}

pub fn takes_back(source: &CollectionDescription, row: &TelemetryRecord) -> bool {
    !takes_back_incident_rows_only(source) || DiagnosticOriginalCondition::from_record(source, row).is_some()
}

pub fn source_read_retains_rows(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<bool> {
    Ok(source_read_result_focus(source, investigation)?.is_some())
}

impl DiagnosticCapturePolicy for BuiltinCaptureFiles {
    type Focus = SourceReadFocus;

    fn eligible_manifest(
        source: &CollectionDescription,
        lineage: Option<&DiagnosticInvestigationLineage>,
        coverage: &ReferenceCoverage,
    ) -> Result<bool> {
        eligible_manifest(source, lineage, coverage)
    }

    fn cacheable(source: &CollectionDescription, lineage: Option<&DiagnosticInvestigationLineage>) -> Result<bool> {
        evidence_cache_source(source, lineage)
    }

    fn result_focus<'a>(
        source: &CollectionDescription,
        lineage: Option<&'a DiagnosticInvestigationLineage>,
    ) -> Result<Option<&'a SourceReadFocus>> {
        source_read_result_focus(source, lineage)
    }

    fn retains_record(focus: &SourceReadFocus, row: &TelemetryRecord) -> bool {
        focus.retains_result_record(row)
    }
}

#[cfg(test)]
mod tests;
