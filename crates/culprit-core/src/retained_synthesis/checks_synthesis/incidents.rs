use super::{
    CollectionDescription, DerivedIncident, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticOriginalCondition,
    DiagnosticPopulation, DiagnosticSignal, DiagnosticSourceKind, ExportedRecord, IncidentReferences, NativeReplay,
    OutputBudget, Result, TelemetryRecord, explanations, invalid, queries,
};
use crate::evidence::NativeProjection;
use crate::telemetry::DiagnosticRevision;
use crate::telemetry::MssqlDiagnosticSignal;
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
        for (focus, answer) in explanations::source_answers::answered_stages(episode) {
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
            && let Some(original) = self.originals.capture(capture)?
            && !episode.accepts_recovery(proof, original.source(), original.original(), None)
        {
            return Err(locate_error!(invalid()));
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
    if let Some(matches) = episode.contributes_original_page(reference, source, row, originals)? {
        return Ok(matches);
    }
    let expected = scope.key()?;
    if primary.is_some()
        || source.diagnostic_scope().and_then(|original| original.key()).is_ok_and(|key| key == expected)
    {
        return Ok(true);
    }
    if let DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { parent, key, statement_identity, .. }) =
        &episode.signal
        && parent.as_ref() == reference
    {
        return Ok(source.target.telemetry_id()? == scope.target.telemetry_id()?
            && source.partition == scope.partition
            && matches!(&row.record, TelemetryRecord::Activity(observation)
                if &observation.key == key && observation.statement_identity.as_ref() == Some(statement_identity)));
    }
    for (focus, answer) in explanations::source_answers::answered_stages(episode) {
        if answer.references().any(|evidence| evidence == reference) && answer.result() == &reference.capture_ref() {
            return explanations::source_answers::matches_result(focus, answer, source);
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
    let reference = match &episode.signal {
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { parent, .. }) => parent.as_ref(),
        _ => &episode.first,
    };
    let Some((original, position)) = originals.resolve(reference)? else { return Ok(vec![]) };
    let row = &original.records()[position].row().record;
    if let TelemetryRecord::Activity(observation) = row
        && (episode.signal.activity_key() != Some(&observation.key)
            || matches!(&episode.signal, DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { statement_identity, .. })
                if observation.statement_identity.as_ref() != Some(statement_identity)))
    {
        return Err(locate_error!(invalid()));
    }
    Ok(queries::from_record(original, position)?.into_iter().collect())
}
