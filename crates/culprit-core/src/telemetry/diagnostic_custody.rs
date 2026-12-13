//! Native diagnostic eligibility and focus are decided against the authenticated original.
use super::{
    BuiltinCaptureFiles, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE, DiagnosticFocus,
    DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, DiagnosticSourceKind, Error, Result,
    SnapshotDataset, SourceObservation, SourceReadFocus, StateSnapshotDescription, TelemetryRecord,
    diagnostic_original_source_kind,
};
use culprit_model::error_detail::OutboxProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCapturePolicy;
use culprit_protocol::{CollectionTarget, ReferenceCoverage, SourcePartition};

fn integrity() -> Error {
    OutboxProblem::Integrity.error()
}

pub fn eligible_source(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<bool> {
    let intent = investigation_intent(source, investigation)?;
    if diagnostic_original_source_kind(source).is_some() {
        return Ok(investigation.is_none());
    }
    if intent.as_ref().is_some_and(|intent| matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. })) {
        return Ok(matches!(source.target, CollectionTarget::Database(_)));
    }
    Ok(match (&source.observation, &source.target) {
        (SourceObservation::Activity { header: None, scope: None, .. }, CollectionTarget::Database(_)) => true,
        // The authenticated intent/Core scope already binds the exact target/member/epoch and supported
        // question. A shared Worker source result must enter the same durable input owner as a DB result.
        (obs, _) if obs.is_source_read_result() => {
            source.observation.covers_request()
                && intent.as_ref().is_some_and(|intent| matches!(intent.focus, DiagnosticFocus::SourceRead { .. }))
        }
        (obs, CollectionTarget::Database(_))
            if obs.page_wait_targets().and_then(|capture| capture.original_activity).is_some() =>
        {
            true
        }
        (obs, target) => obs.focused_analysis().is_some_and(|analysis| analysis.admits(target, intent.as_ref())),
    })
}

/// Canonical identity closure is required for history receipts; unavailable SQL bodies remain independent.
/// Both local commit and archive replay use the authenticated manifest's original reference coverage.
pub fn eligible_manifest(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
    references: &ReferenceCoverage,
) -> Result<bool> {
    Ok(eligible_source(source, investigation)?
        && (diagnostic_original_source_kind(source) != Some(DiagnosticSourceKind::QueryHistory)
            || references.is_valid() && references.complete))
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
    if source.observation.page_wait_targets().is_some() {
        return Ok(source.partition_is_consistent()
            && source.observation.covers_request()
            && (investigation.is_none() || eligible_source(source, investigation)?));
    }
    if shared_owner_source(source) {
        return Ok(investigation.is_none());
    }
    eligible_source(source, investigation)
}

pub fn investigation_intent(
    source: &CollectionDescription,
    investigation: Option<&DiagnosticInvestigationLineage>,
) -> Result<Option<DiagnosticInvestigationIntent>> {
    let Some(investigation) = investigation else { return Ok(None) };
    investigation
        .intent_for_source(source)
        .map(Some)
        .map_err(|_| locate_error!(integrity(), "outbox.investigation.lineage_matches_source"))
}

pub fn shared_owner_source(source: &CollectionDescription) -> bool {
    matches!(
        (&source.target, &source.partition, &source.observation),
        (
            CollectionTarget::Shared(resource),
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) },
            SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription { dataset: SnapshotDataset::Operational, .. },
                header: None,
                scope: None,
            }
        ) if member == resource && source.partition.is_qualified()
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
    let lineage = investigation.ok_or_else(|| locate_error!(integrity(), "outbox.source_read.lineage_present"))?;
    let DiagnosticFocus::SourceRead { focus } = &lineage.focus else {
        return Err(locate_error!(integrity(), "outbox.source_read.focus_variant"));
    };
    if intent.focus != lineage.focus {
        return Err(locate_error!(integrity(), "outbox.source_read.focus_matches_intent"));
    }
    Ok(focus.retains_result_rows().then_some(focus.as_ref()))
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
