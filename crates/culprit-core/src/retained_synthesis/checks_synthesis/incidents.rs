#[cfg(test)]
use super::DefinitionPayload;
use super::{
    CollectionDescription, DerivedDiagnosisDescription, DerivedIncident, DerivedIncidentQuery, DiagnosticEpisode,
    DiagnosticEvidenceRef, DiagnosticOriginalCondition, DiagnosticPopulation, DiagnosticScope, DiagnosticSignal,
    DiagnosticSourceKind, ExportedRecord, IncidentDatabaseSelector, OutputBudget, Result, RetainedAccess,
    TelemetryRange, TelemetryRecord, digest, explanations, incident_queries, invalid, queries,
};
use crate::evidence::NativeProjection;
use crate::t;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::locate_error;
use std::collections::BTreeSet;

fn revision_rows(original: &dyn OriginalProjection<NativeProjection>) -> Vec<(&ExportedRecord, u32)> {
    original
        .records()
        .iter()
        .filter(|row| matches!(row.row().record, TelemetryRecord::Operational(_)))
        .map(|row| (row.row(), row.row_ordinal()))
        .collect()
}

pub(super) fn validate_contributing_originals(
    primary: &dyn OriginalProjection<NativeProjection>,
    originals: &[&dyn OriginalProjection<NativeProjection>],
) -> Result<()> {
    let rows = revision_rows(primary);
    let revisions = crate::retained_synthesis::incident_history::bind_original(
        primary.source(),
        primary.original(),
        &rows,
        primary.is_read_complete(),
    )?;
    for (revision, _) in revisions {
        let episode = &revision.episode;
        if let Some(report) = &episode.report
            && let Some((original, position)) = resolve(originals, report.evidence())?
            && !report.matches_observation(episode, original.source(), original.records()[position].row())
        {
            return Err(locate_error!(invalid()));
        }
        for (focus, answer) in explanations::source_answers::answered_stages(episode) {
            explanations::source_answers::has_original(originals, focus, answer)?;
        }
        let references = revision.inputs.iter().chain([&episode.first, &episode.latest]).chain(episode.peak.iter());
        for reference in references {
            let Some((original, position)) = resolve(originals, reference)? else { continue };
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
    originals: &[&dyn OriginalProjection<NativeProjection>],
) -> Result<bool> {
    let scope = &episode.scope;
    if source.target.engine() != scope.target.engine() {
        return Ok(false);
    }
    if let Some(matches) = episode.contributes_original_page(reference, source, row, originals)? {
        return Ok(matches);
    }
    let expected = scope.key()?;
    if DiagnosticScope::from_source(source).and_then(|original| original.key()).is_ok_and(|key| key == expected) {
        return Ok(true);
    }
    if let Some(report) = &episode.report
        && report.references().any(|entry| entry == reference)
        && report.evidence().capture_ref() == reference.capture_ref()
        && report.evidence() == reference
    {
        return Ok(report.matches_observation(episode, source, row));
    }
    if let DiagnosticSignal::PageTaskWait { parent, key, statement_identity, .. } = &episode.signal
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
    originals: &[&dyn OriginalProjection<NativeProjection>],
    description: &DerivedDiagnosisDescription,
    engine: RetainedAccess<'_>,
    budget: &mut OutputBudget,
) -> Result<Vec<DerivedIncident>> {
    let primary = *originals.first().ok_or_else(|| locate_error!(invalid()))?;
    let rows = revision_rows(primary);
    let history = crate::retained_synthesis::incident_history::from_original(
        primary.source(),
        primary.original(),
        &rows,
        primary.is_read_complete(),
    )?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let mut output = Vec::with_capacity(history.entries.len());
    let explanations = explanations::IncidentExplanations::new(originals);
    for mut entry in history.entries {
        for issue in &description.context_issues {
            let reason = issue.explanation();
            if !entry.reasons.contains(&reason) {
                entry.reasons.push(reason);
            }
        }
        let position=primary.records().iter().position(|row|matches!(&row.row().record,
            TelemetryRecord::Operational(crate::Observation { body:crate::ObservationBody::DiagnosticRevision(revision), .. }) if revision.id==entry.revision_id)).ok_or_else(|| locate_error!(invalid()))?;
        let TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::DiagnosticRevision(revision),
            ..
        }) = &primary.records()[position].row().record
        else {
            return Err(locate_error!(invalid()));
        };
        let episode = &revision.episode;
        let mut affected_queries = affected(originals, episode)?;
        let roster = engine.roster();
        let mut explanation = explanations.for_episode_in(episode, roster)?;
        affected_queries.extend(explanation.affected.iter().cloned());
        let mut affected_queries = distinct(affected_queries)?;
        let original_interval = match (&episode.signal, &episode.scope.population) {
            (
                DiagnosticSignal::OriginalObservation {
                    condition: DiagnosticOriginalCondition::MssqlQueryHistory { .. },
                    ..
                },
                DiagnosticPopulation::Source {
                    source: DiagnosticSourceKind::QueryHistory,
                    range: TelemetryRange::NativeInterval { interval },
                },
            ) => Some(interval.clone()),
            _ => None,
        };
        let caller = if affected_queries.len() == 1 { affected_queries[0].caller.clone() } else { None };
        if let Some(reason) = incident_queries::limit_details(
            &mut affected_queries,
            &mut explanation.culprits,
            &mut explanation.candidates,
        )? {
            explanation.limitations.push(reason);
        }
        for reason in &explanation.limitations {
            if !entry.reasons.contains(reason) {
                entry.reasons.push(reason.clone());
            }
        }
        let mut reason_messages = Vec::new();
        if !explanation.limitation_messages.is_empty() {
            reason_messages.resize(entry.reasons.len(), None);
            for message in &explanation.limitation_messages {
                entry.reasons.push(message.render());
                reason_messages.push(Some(message.clone()));
            }
        }
        for evidence in &explanation.context_evidence {
            let reference = evidence.reference.as_ref().ok_or_else(|| locate_error!(invalid()))?;
            if !description.contains_capture_for(reference) {
                return Err(locate_error!(invalid()));
            }
            if !entry.evidence.iter().any(|before| before.reference.as_ref() == Some(reference)) {
                entry.evidence.push(evidence.clone());
            }
        }
        let attribution_status = explanation.attribution_status();
        let candidates = explanation.candidates;
        let culprits = explanation.culprits;
        let mut incident = DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            database: database.clone(),
            display: description.display.clone(),
            revision_reference: primary.reference(position)?,
            victim_summary: explanation.victim_summary.unwrap_or_else(|| entry.title.clone()),
            original_interval,
            affected_queries,
            culprit_queries: culprits,
            attribution_status,
            candidate_queries: candidates,
            mechanism: explanation.mechanism,
            developer_action: explanation.action.unwrap_or_else(|| entry.next_step.clone()),
            verification: explanation.verify.unwrap_or_else(|| t!("view.synthesis.verify")),
            caller,
            entry,
            messages: crate::DerivedIncidentMessages {
                victim_summary: explanation.victim_message,
                mechanism: explanation.mechanism_message,
                developer_action: explanation.action_message,
                reasons: reason_messages,
            },
        };
        incident.redact_for_grammar(engine.owner().grammar());
        budget.admit(&incident)?;
        output.push(incident);
    }
    Ok(output)
}

fn affected(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
) -> Result<Vec<DerivedIncidentQuery>> {
    // A task-point episode starts at the page receipt. Its explicit Activity parent owns the affected
    // historical statement; no later request or SQL-by-name join can substitute for that parent.
    let reference = match &episode.signal {
        DiagnosticSignal::PageTaskWait { parent, .. } => parent.as_ref(),
        _ => &episode.first,
    };
    let Some((original, position)) = resolve(originals, reference)? else { return Ok(vec![]) };
    let row = &original.records()[position].row().record;
    if let TelemetryRecord::Activity(observation) = row
        && (episode.signal.activity_key() != Some(&observation.key)
            || matches!(&episode.signal, DiagnosticSignal::PageTaskWait { statement_identity, .. }
                if observation.statement_identity.as_ref() != Some(statement_identity)))
    {
        return Err(locate_error!(invalid()));
    }
    Ok(queries::from_record(original, position)?.into_iter().collect())
}

pub fn resolve<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<(&'a dyn OriginalProjection<NativeProjection>, usize)>> {
    if !reference.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let Some(original) = originals.iter().copied().find(|original| original.capture() == &reference.capture) else {
        return Ok(None);
    };
    if original.original() != &reference.capture_ref() {
        return Err(locate_error!(invalid()));
    }
    let Some((position, row)) = original
        .records()
        .iter()
        .enumerate()
        .find(|(_, row)| row.row_ordinal() == reference.row_ordinal && row.batch_id() == reference.batch_id)
    else {
        return Ok(None);
    };
    if row.row().record_id.as_ref() != Some(&reference.record_id)
        || row.native_payload_sha256() != reference.payload_sha256
        || row.row().representation_version != reference.representation_version
        || row.row().record.native_identity() != reference.native_key
    {
        return Err(locate_error!(invalid()));
    }
    Ok(Some((original, position)))
}

pub(super) fn distinct(queries: Vec<DerivedIncidentQuery>) -> Result<Vec<DerivedIncidentQuery>> {
    let mut keys = BTreeSet::new();
    let mut output = Vec::new();
    for query in queries {
        let encoded = serde_json::to_vec(&query).map_err(|_| locate_error!(invalid()))?;
        if keys.insert(digest(&encoded)) {
            output.push(query)
        }
    }
    Ok(output)
}

#[cfg(test)]
mod redaction_tests {
    use super::DefinitionPayload;

    use crate::evidence::test_support;

    #[test]
    fn the_incident_row_masks_dollar_quotes_with_the_supplied_grammar() {
        let mut incident = test_support::derived_diagnosis_output(false, false).1.incidents.remove(0);
        let query = incident.affected_queries.first_mut().unwrap();
        let canary = "orders-grammar-canary";
        let owner = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL])
            .unwrap()
            .require(&crate::engine_ids::MSSQL)
            .unwrap();
        query.sql = DefinitionPayload::sql_with_grammar(&format!("SELECT $token${canary}$token$"), owner.grammar());
        assert!(!serde_json::to_string(&query.sql).unwrap().contains(canary));
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        incident.redact_for_grammar(roster.require(&crate::engine_ids::POSTGRES).unwrap().grammar());
        assert!(!serde_json::to_string(&incident.affected_queries[0].sql).unwrap().contains(canary));
    }
}
