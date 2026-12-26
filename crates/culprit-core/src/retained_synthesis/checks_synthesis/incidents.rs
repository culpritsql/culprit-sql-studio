use super::{
    CollectionDescription, DerivedIncident, DiagnosticEpisode, DiagnosticSignal, EarlierAnalyses, ExportedRecord,
    IncidentReferences, NativeReplay, Result, explanations, invalid,
};
use crate::evidence::NativeProjection;
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticRevision};
use culprit_checks::case::JudgedExplanation;
use culprit_model::{Error, ErrorDetail, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticAncestryTarget, DiagnosticEvidenceRef,
    IncidentDatabaseSelector, RefusedEvidence, derived_diagnosis::DerivedDiagnosisDescription,
};
use std::collections::HashMap;

use culprit_evidence::original_projection::references::ReferencedRows;
use culprit_model::locate_error;

pub(super) struct Batch<'a> {
    revisions: ReferencedRows<'a, DiagnosticRevision>,
    explanations: explanations::IncidentExplanations<'a>,
    /// The revisions with evidence that belongs to something else.
    refused: HashMap<String, Error>,
}

/// Whether evidence doesn't belong to its incident, or contradicts it. That says nothing about the other incidents. Every
/// other error is about the whole original.
pub(super) fn is_refusal(error: &Error) -> bool {
    use DeliveryProblem::{Integrity, InvalidContract};
    matches!(error.detail, Some(ErrorDetail::Delivery(Integrity | InvalidContract)))
}

impl<'a> Batch<'a> {
    pub(super) fn prepare(
        revisions: ReferencedRows<'a, DiagnosticRevision>,
        originals: &'a [&'a NativeProjection<'a>],
        earlier: EarlierAnalyses<'a>,
    ) -> Result<Self> {
        let explanations = explanations::IncidentExplanations::new(originals).after(earlier);
        let refused = refused_originals(&revisions, &explanations)?;
        Ok(Self { revisions, explanations, refused })
    }

    /// From the first poll that saw one of them to the last.
    pub(super) fn seen(&self) -> Option<(&UtcInstant, &UtcInstant)> {
        let episodes = || self.revisions.entries().iter().map(|(revision, _)| &revision.episode);
        let first = episodes().map(|episode| &episode.first_seen_at).min_by_key(|at| at.datetime())?;
        Some((first, episodes().map(|episode| &episode.last_seen_at).max_by_key(|at| at.datetime())?))
    }
}

fn refused_originals(
    revisions: &ReferencedRows<'_, DiagnosticRevision>,
    explanations: &explanations::IncidentExplanations<'_>,
) -> Result<HashMap<String, Error>> {
    // Historical revisions often carry the same answer unchanged. Verify the
    // full response once, never reusing that result for a changed claim.
    let mut verified = HashMap::new();
    let mut refused = HashMap::new();
    for (revision, _) in revisions.entries() {
        let (episode, links) = (&revision.episode, revision.referenced_evidence()?);
        let mut answers = episode.source_reads.answers();
        let checked = answers.try_for_each(|(focus, answer)| {
            let capture = &answer.result().capture;
            if verified.get(capture) != Some(&(focus, answer)) {
                explanations::source_answers::verify_answer(&explanations.originals, focus, answer)?;
                verified.insert(capture, (focus, answer));
            }
            Ok(())
        });
        match checked.and_then(|()| explanations.validate_ancestry(episode, links)) {
            Err(error) if is_refusal(&error) => {
                refused.insert(revision.id.clone(), error);
            }
            checked => checked?,
        }
    }
    Ok(refused)
}

impl explanations::IncidentExplanations<'_> {
    pub(super) fn validate_ancestry(
        &self,
        episode: &DiagnosticEpisode,
        links: Vec<DiagnosticAncestryReference<'_>>,
    ) -> Result<()> {
        for link in &links {
            if let Some(linked) = self.originals.capture(&link.target.capture_ref())?
                && !episode.accepts_link(link, linked.projection().source())
            {
                return Err(locate_error!(invalid()));
            }
        }
        self.validate_links(episode, links)?;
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

    fn validate_links<'r>(
        &self,
        episode: &DiagnosticEpisode,
        links: impl IntoIterator<Item = DiagnosticAncestryReference<'r>>,
    ) -> Result<()> {
        self.originals.verify_ancestry(episode.scope.target.engine(), links, |reference, source, row| {
            contributes_to_episode(episode, reference, source, row, &self.originals)
        })
    }

    /// One row by itself, whatever else the incident refers to.
    pub(super) fn is_its_own(&self, episode: &DiagnosticEpisode, row: &DiagnosticEvidenceRef) -> bool {
        let target = DiagnosticAncestryTarget::Record(row);
        let link = DiagnosticAncestryReference { role: DiagnosticAncestryRole::FirstObservation, target };
        self.validate_links(episode, [link]).is_ok()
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
    if let Some(contradicted) = episode.is_contradicted_by(reference, source, &row.record) {
        return Ok(!contradicted);
    }
    if let Some(report) = &episode.report
        && report.prerequisite() == Some(reference)
    {
        let Some((original, position)) = originals.resolve(report.evidence())? else { return Ok(false) };
        let primary = (original.source(), &original.records()[position].row().record);
        return Ok(episode.report_matches_prerequisite(primary, (source, &row.record)));
    }
    if primary.is_some() || source.is_in_scope(scope) {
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
) -> Result<(Vec<DerivedIncident>, Vec<RefusedEvidence>)> {
    let Batch { revisions, explanations, refused } = batch;
    let primary = replay.selection.primary();
    let history = crate::retained_synthesis::incident_history::explain_revisions(
        revisions.entries(),
        revisions.is_read_complete(),
    )?;
    let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
    let polls = replay.polls.iter().flat_map(|page| &page.kept).map(|wait| wait.capture.clone());
    let others = explanations.other_answers().iter().flat_map(|other| other.case.captures());
    let kept: Vec<_> = polls.chain(others).collect();
    let mut output = Vec::with_capacity(history.entries.len());
    let mut without_evidence = Vec::new();
    for entry in history.entries {
        let original = entry.original.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let revision = revisions.resolve(original)?;
        let episode = &revision.episode;
        let explained = match refused.get(&revision.id) {
            Some(error) => Err(error.clone()),
            None => explanations.for_replay(replay, episode),
        };
        let (JudgedExplanation { explanation, verdict }, earlier, history) = match explained {
            Err(error) if is_refusal(&error) => {
                without_evidence.push(RefusedEvidence { incident: episode.id.clone(), error });
                let (explained, earlier) = explanations.without_evidence(replay, episode)?;
                (explained, earlier, None)
            }
            explained => {
                let earlier = explanations.earlier_answer(episode)?.map(|(earlier, _)| earlier);
                (explained?, earlier, explanations.later_history(episode, replay.engine.roster())?)
            }
        };
        let original_interval = explanations.recorded_interval(episode)?;
        let engine = replay.engine.id();
        let mut incident =
            explanation.finish(verdict, engine, entry, description, database.clone(), original_interval)?;
        // Which statement comes first is known only now.
        let waits = history.map(|history| history.waits_of(&incident.case)).transpose()?.unwrap_or_default();
        if !waits.is_empty() {
            incident.case.impact.shares = waits;
        }
        incident.case.name_kept(&kept);
        if let Some(earlier) = earlier {
            incident.take_over_from(earlier, description);
        }
        incident.redact_for_grammar(replay.engine.owner().grammar())?;
        output.push(incident);
    }
    Ok((worst_first(output), without_evidence))
}

/// If there is no room for all of them, the first ones are saved.
fn worst_first(incidents: Vec<DerivedIncident>) -> Vec<DerivedIncident> {
    let mut ranked: Vec<_> = incidents.into_iter().map(|incident| (incident.ranked(), incident)).collect();
    ranked.sort_by(|(one, _), (other, _)| one.compare(other));
    ranked.into_iter().map(|(_, incident)| incident).collect()
}

#[cfg(test)]
mod tests;
