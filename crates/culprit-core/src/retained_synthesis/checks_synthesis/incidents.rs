use super::{
    CollectionDescription, DerivedIncident, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticOriginalCondition,
    DiagnosticPopulation, DiagnosticSignal, DiagnosticSourceKind, ExportedRecord, IncidentReferences, NativeReplay,
    OutputBudget, Result, TelemetryRecord, explanations, invalid, queries,
};
use crate::evidence::NativeProjection;
use crate::telemetry::DiagnosticRevision;
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, TelemetryRange, derived_diagnosis::DerivedDiagnosisDescription,
};

use culprit_evidence::original_projection::{OriginalProjection, references::ReferencedRows};
use culprit_model::locate_error;

pub(super) struct Batch<'a> {
    revisions: ReferencedRows<'a, DiagnosticRevision>,
    explanations: explanations::IncidentExplanations<'a>,
}

impl<'a> Batch<'a> {
    pub(super) fn prepare(
        revisions: ReferencedRows<'a, DiagnosticRevision>,
        originals: &'a [&'a dyn OriginalProjection<NativeProjection>],
    ) -> Result<Self> {
        let explanations = explanations::IncidentExplanations::new(originals);
        validate_contributing_originals(&revisions, &explanations)?;
        Ok(Self { revisions, explanations })
    }
}

fn validate_contributing_originals(
    revisions: &ReferencedRows<'_, DiagnosticRevision>,
    explanations: &explanations::IncidentExplanations<'_>,
) -> Result<()> {
    // Historical revisions often carry the same answer unchanged. Verify the
    // full response once, never reusing that result for a changed claim.
    let mut verified = std::collections::HashMap::new();
    for (revision, _) in revisions.entries() {
        let episode = &revision.episode;
        for (focus, answer) in episode.source_reads.answers() {
            let capture = &answer.result().capture;
            if verified.get(capture) != Some(&(focus, answer)) {
                explanations::source_answers::verify_answer(&explanations.originals, focus, answer)?;
                verified.insert(capture, (focus, answer));
            }
        }
        explanations.validate_ancestry(episode, revision.referenced_evidence()?)?;
    }
    Ok(())
}

impl explanations::IncidentExplanations<'_> {
    pub(super) fn validate_ancestry(
        &self,
        episode: &DiagnosticEpisode,
        links: Vec<culprit_protocol::DiagnosticAncestryReference<'_>>,
    ) -> Result<()> {
        self.originals.verify_ancestry(episode.scope.target.engine(), links, |reference, source, row| {
            contributes_to_episode(episode, reference, source, row, &self.originals)
        })?;
        // A complete-scope recovery can legitimately have no rows. Its actual
        // native coverage and clock must still be able to settle this episode.
        if let Some(proof @ culprit_protocol::DiagnosticRecoveryProof::CompleteScope { capture }) = &episode.recovery
            && let Some(result) = self.originals.capture(capture)?
        {
            let original = result.projection();
            if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. }) {
                if !episode.matches_recovery_header(proof, original.source(), capture, None) {
                    return Err(locate_error!(invalid()));
                }
            } else {
                let rows = queries::activity_rows(original)?;
                let references = (0..rows.len())
                    .map(|index| culprit_evidence::original_projection::references::reference_at(original, index))
                    .collect::<Result<Vec<_>>>()?;
                if !original.is_read_complete() {
                    return Err(locate_error!(invalid()));
                }
                let frame = super::ActivityFrameEvidence::from_capture(
                    original.source(),
                    original.original(),
                    references.iter().zip(rows.iter().map(|row| row.observation)),
                )?;
                if !episode.accepts_activity_recovery(proof, &frame) {
                    return Err(locate_error!(invalid()));
                }
            }
        }
        Ok(())
    }
}

fn contributes_to_episode(
    episode: &DiagnosticEpisode,
    reference: &DiagnosticEvidenceRef,
    source: &CollectionDescription,
    row: &ExportedRecord,
    originals: &IncidentReferences<'_>,
) -> Result<bool> {
    let scope = &episode.scope;
    let primary = episode.report.as_ref().filter(|report| report.evidence() == reference);
    if primary.is_some_and(|report| !report.matches_observation(episode, source, row)) {
        return Ok(false);
    }
    if let Some(matches) = episode.matches_task_input(reference, source, &row.record) {
        return Ok(matches);
    }
    if let Some(report) = &episode.report
        && report.prerequisite() == Some(reference)
    {
        let Some((original, position)) = originals.resolve(report.evidence())? else { return Ok(false) };
        let primary = (original.source(), &original.records()[position].row().record);
        return Ok(report.matches_prerequisite(episode, primary, (source, &row.record)));
    }
    let expected = scope.key()?;
    if primary.is_some()
        || source.diagnostic_scope().and_then(|original| original.key()).is_ok_and(|key| key == expected)
    {
        return Ok(true);
    }
    for (focus, answer) in episode.source_reads.answers() {
        if answer.references().any(|evidence| evidence == reference) && answer.result() == &reference.capture_ref() {
            return Ok(answer.retained_execution(focus, source)?.is_some());
        }
        if focus.basis.as_ref() == reference {
            return Ok(focus.matches_original_structure(source, row));
        }
    }
    // Focused peers are from the same authenticated body as the validated report's primary row.
    if let Some(report) = &episode.report
        && report.references().any(|entry| entry == reference)
        && report.evidence().capture_ref() == reference.capture_ref()
    {
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn project(
    replay: &NativeReplay<'_>,
    batch: &Batch<'_>,
    description: &DerivedDiagnosisDescription,
    budget: &mut OutputBudget,
) -> Result<Vec<DerivedIncident>> {
    let Batch { revisions, explanations } = batch;
    let primary = replay.selection.primary();
    let history = crate::retained_synthesis::incident_history::explain_revisions(
        revisions.entries(),
        revisions.is_read_complete(),
    )?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let mut output = Vec::with_capacity(history.entries.len());
    for entry in history.entries {
        let original = entry.original.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let revision = revisions.resolve(original)?;
        let episode = &revision.episode;
        let affected_queries = affected(&explanations.originals, episode)?;
        let explanation = explanations.for_replay(replay, episode)?;
        let original_interval = match (&episode.signal, &episode.scope.population) {
            (
                DiagnosticSignal::OriginalObservation { condition: DiagnosticOriginalCondition::Mssql(native), .. },
                DiagnosticPopulation::Source {
                    source: DiagnosticSourceKind::QueryHistory,
                    range: TelemetryRange::NativeInterval { interval },
                },
            ) if native.query_history().is_some() => Some(interval.clone()),
            _ => None,
        };
        let mut incident =
            explanation.finish(entry, affected_queries, description, database.clone(), original_interval)?;
        incident.redact_for_grammar(replay.engine.owner().grammar())?;
        budget.admit(&incident)?;
        output.push(incident);
    }
    Ok(output)
}

fn affected(originals: &IncidentReferences<'_>, episode: &DiagnosticEpisode) -> Result<Vec<DerivedIncidentQuery>> {
    // A task-point episode starts at the page receipt. Its explicit Activity parent owns the affected
    // historical statement; no later request or SQL-by-name join can substitute for that parent.
    let reference = episode.signal.task_point().map_or(&episode.first, |point| point.parent);
    let Some((original, position)) = originals.resolve(reference)? else { return Ok(vec![]) };
    let row = &original.records()[position].row().record;
    if let TelemetryRecord::Activity(observation) = row
        && episode.signal.activity_key() != Some(&observation.key)
    {
        return Err(locate_error!(invalid()));
    }
    Ok(queries::from_record(original, position)?.into_iter().collect())
}
