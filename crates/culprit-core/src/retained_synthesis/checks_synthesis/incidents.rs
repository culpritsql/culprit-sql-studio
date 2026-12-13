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
        validate_contributing_originals(&revisions, &explanations.originals)?;
        Ok(Self { revisions, explanations })
    }
}

fn validate_contributing_originals(
    revisions: &ReferencedRows<'_, DiagnosticRevision>,
    originals: &IncidentReferences<'_>,
) -> Result<()> {
    // Historical revisions often carry the same answer unchanged. Verify the
    // full response once, never reusing that result for a changed claim.
    let mut verified = std::collections::HashMap::new();
    for (revision, _) in revisions.entries() {
        let episode = &revision.episode;
        if let Some(report) = &episode.report
            && let Some((original, position)) = originals.resolve(report.evidence())?
            && !report.matches_observation(episode, original.source(), original.records()[position].row())
        {
            return Err(locate_error!(invalid()));
        }
        for (focus, answer) in explanations::source_answers::answered_stages(episode) {
            let capture = &answer.result().capture;
            if verified.get(capture) != Some(&(focus, answer)) {
                explanations::source_answers::verify_answer(originals, focus, answer)?;
                verified.insert(capture, (focus, answer));
            }
        }
        let references = revision.inputs.iter().chain([&episode.first, &episode.latest]).chain(episode.peak.iter());
        for reference in references {
            let Some((original, position)) = originals.resolve(reference)? else { continue };
            let row = original.records()[position].row();
            if !contributes_to_episode(episode, reference, original.source(), row, originals)? {
                return Err(locate_error!(invalid()));
            }
            let mut owners = culprit_evidence::original_projection::OriginalOwners::default();
            owners.include(original.source(), [row]).map_err(|_| locate_error!(invalid()))?;
            if !owners.agree_with(original.source().target.engine()) {
                return Err(locate_error!(invalid()));
            }
        }
    }
    Ok(())
}

fn contributes_to_episode(
    episode: &DiagnosticEpisode,
    reference: &DiagnosticEvidenceRef,
    source: &CollectionDescription,
    row: &ExportedRecord,
    originals: &IncidentReferences<'_>,
) -> Result<bool> {
    let scope = &episode.scope;
    if source.target.engine() != scope.target.engine() {
        return Ok(false);
    }
    if let Some(matches) = episode.contributes_original_page(reference, source, row, originals)? {
        return Ok(matches);
    }
    let expected = scope.key()?;
    if source.diagnostic_scope().and_then(|original| original.key()).is_ok_and(|key| key == expected) {
        return Ok(true);
    }
    if let Some(report) = &episode.report
        && report.references().any(|entry| entry == reference)
        && report.evidence().capture_ref() == reference.capture_ref()
        && report.evidence() == reference
    {
        return Ok(report.matches_observation(episode, source, row));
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
