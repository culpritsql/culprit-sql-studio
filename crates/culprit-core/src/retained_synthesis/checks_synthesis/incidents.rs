use super::{
    CollectionDescription, DerivedIncident, DiagnosticEpisode, DiagnosticSignal, EarlierAnswers, ExportedRecord,
    IncidentReferences, NativeReplay, OutputBudget, Result, explanations, invalid,
};
use crate::evidence::NativeProjection;
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticRevision};
use culprit_checks::case::JudgedExplanation;
use culprit_protocol::{
    DiagnosticEvidenceRef, IncidentDatabaseSelector, derived_diagnosis::DerivedDiagnosisDescription,
};

use culprit_evidence::original_projection::references::ReferencedRows;
use culprit_model::locate_error;

pub(super) struct Batch<'a> {
    revisions: ReferencedRows<'a, DiagnosticRevision>,
    explanations: explanations::IncidentExplanations<'a>,
}

impl<'a> Batch<'a> {
    pub(super) fn prepare(
        revisions: ReferencedRows<'a, DiagnosticRevision>,
        originals: &'a [&'a NativeProjection<'a>],
        earlier: Option<&'a EarlierAnswers>,
    ) -> Result<Self> {
        let explanations = explanations::IncidentExplanations::new(originals).after(earlier);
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
                let activity = crate::retained_synthesis::activity::recorded(original)?;
                if !activity.is_read_complete() {
                    return Err(locate_error!(invalid()));
                }
                let frame = activity.frame()?;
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
    if primary.is_some() && !episode.report_matches_observation(source, row) {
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
        return Ok(episode.report_matches_prerequisite(primary, (source, &row.record)));
    }
    let expected = scope.key()?;
    if primary.is_some()
        || source.scope_like(scope).and_then(|original| original.key()).is_ok_and(|key| key == expected)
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
        // If another incident had asked, the counters of the request that was asked about are that one's report.
        if focus.asked_about(source, &DiagnosticOriginalRow { reference, record: &row.record }) {
            return Ok(true);
        }
    }
    if let Some(report) = &episode.report
        && report.definitions().contains(reference)
    {
        let measured = report.references().filter(|entry| !report.definitions().contains(entry));
        let measured = measured.map(|entry| originals.resolve(entry)).collect::<Result<Option<Vec<_>>>>()?;
        if source.target.telemetry_id()? != scope.target.telemetry_id()? {
            return Ok(false);
        }
        // Without the hour, nothing is said with this text either.
        let Some(measured) = measured else { return Ok(true) };
        let mut measured = measured.iter().map(|(original, position)| &original.records()[*position].row().record);
        return source.defines(&row.record, &mut measured);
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
    let query_history = crate::native_spec(replay.engine.owner()).query_history();
    let mut output = Vec::with_capacity(history.entries.len());
    for entry in history.entries {
        let original = entry.original.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let revision = revisions.resolve(original)?;
        let episode = &revision.episode;
        let JudgedExplanation { explanation, verdict } = explanations.for_replay(replay, episode)?;
        let original_interval = query_history.episode_interval(episode);
        let engine = replay.engine.id();
        let mut incident =
            explanation.finish(verdict, engine, entry, description, database.clone(), original_interval)?;
        if let Some((earlier, _)) = explanations.earlier_answer(episode)? {
            incident.take_over_from(earlier, description);
        }
        incident.redact_for_grammar(replay.engine.owner().grammar())?;
        budget.admit(&incident)?;
        output.push(incident);
    }
    Ok(output)
}

#[cfg(test)]
mod tests;
