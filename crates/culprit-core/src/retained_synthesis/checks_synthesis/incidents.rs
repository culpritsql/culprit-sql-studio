use super::{
    CollectionDescription, DerivedIncident, DiagnosticEpisode, DiagnosticSignal, EarlierAnalyses, ExportedRecord,
    IncidentReferences, NativeReplay, Result,
    explanations::{self, Answered, or_nothing},
    invalid,
};
use crate::telemetry::{DiagnosticOriginalRow, DiagnosticRevision, TelemetryRecord};
use culprit_checks::case::{CasePart, JudgedExplanation};
use culprit_evidence::original_projection::{
    SelectedOriginals,
    references::{ReferencedRows, RefusedCaptures},
    usable,
};
use culprit_model::{CaptureIdentity, UtcInstant, locate_error};
use culprit_protocol::{
    DiagnosticAncestryReference, DiagnosticEvidenceRef, IncidentDatabaseSelector, RefusedEvidence,
    derived_diagnosis::DerivedDiagnosisDescription,
};
use std::collections::HashMap;

pub(super) struct Batch<'a> {
    revisions: ReferencedRows<'a, DiagnosticRevision>,
    explanations: explanations::IncidentExplanations<'a>,
    /// For each revision that has some, the captures that can't be used, with the reason.
    refused: HashMap<String, RefusedCaptures>,
    earlier: EarlierAnalyses<'a>,
}

impl<'a> Batch<'a> {
    pub(super) fn prepare(
        revisions: ReferencedRows<'a, DiagnosticRevision>,
        selection: &SelectedOriginals<'a, TelemetryRecord>,
        earlier: EarlierAnalyses<'a>,
    ) -> Result<Self> {
        let explanations = explanations::IncidentExplanations::new(selection.all()).with_refused(selection.refused());
        let explanations = explanations.after(earlier);
        let refused = refused_originals(answered(&revisions, earlier), &explanations)?;
        Ok(Self { revisions, explanations, refused, earlier })
    }

    /// From the beginning of the first one to the end of the last.
    pub(super) fn seen(&self) -> Option<[UtcInstant; 2]> {
        let seen = answered(&self.revisions, self.earlier).map(|revision| revision.episode.seen());
        seen.reduce(|[from, until], [first, last]| [from.min(first), until.max(last)])
    }
}

/// The revisions that get an answer.
fn answered<'r>(
    revisions: &'r ReferencedRows<'_, DiagnosticRevision>,
    earlier: EarlierAnalyses<'r>,
) -> impl Iterator<Item = &'r DiagnosticRevision> {
    let revisions = revisions.entries().iter().map(|(revision, _)| *revision);
    revisions.filter(move |revision| !earlier.says_nothing_new(&revision.id))
}

fn refused_originals<'r>(
    revisions: impl Iterator<Item = &'r DiagnosticRevision>,
    explanations: &explanations::IncidentExplanations<'_>,
) -> Result<HashMap<String, RefusedCaptures>> {
    // Historical revisions often carry the same answer unchanged. Verify the
    // full response once, never reusing that result for a changed claim.
    let mut verified = HashMap::new();
    let mut all = HashMap::new();
    for revision in revisions {
        let (episode, links) = (&revision.episode, revision.referenced_evidence()?);
        let mut refused = Refused::default();
        for (focus, answer) in episode.source_reads.answers() {
            let capture = &answer.result().capture;
            if verified.get(capture) != Some(&(focus, answer)) {
                let checked = explanations::source_answers::verify_answer(&explanations.originals, focus, answer);
                if refused.check(capture, checked)? {
                    verified.insert(capture, (focus, answer));
                }
            }
        }
        for link in links {
            refused.check(&link.target.capture_ref().capture, explanations.validate_link(episode, link))?;
        }
        if let Some(proof) = &episode.recovery {
            refused.check(&proof.capture().capture, explanations.validate_recovery(episode))?;
        }
        if !refused.0.is_empty() {
            all.insert(revision.id.clone(), refused.0);
        }
    }
    Ok(all)
}

#[derive(Default)]
struct Refused(RefusedCaptures);

impl Refused {
    /// Whether the check passed.
    fn check(&mut self, capture: &CaptureIdentity, checked: Result<()>) -> Result<bool> {
        let checked = usable(checked)?;
        let passed = checked.is_ok();
        if let Err(reason) = checked {
            self.0.entry(capture.clone()).or_insert(reason);
        }
        Ok(passed)
    }
}

impl explanations::IncidentExplanations<'_> {
    /// Whether what an incident links to is its own.
    pub(super) fn validate_link(
        &self,
        episode: &DiagnosticEpisode,
        link: DiagnosticAncestryReference<'_>,
    ) -> Result<()> {
        if let Some(linked) = self.originals.capture(&link.target.capture_ref())?
            && !episode.accepts_link(&link, linked.projection().source())
        {
            return Err(locate_error!(invalid()));
        }
        self.originals.verify_ancestry(episode.scope.target.engine(), [link], |reference, source, row| {
            contributes_to_episode(episode, reference, source, row, &self.originals)
        })
    }

    pub(super) fn validate_recovery(&self, episode: &DiagnosticEpisode) -> Result<()> {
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
            } else if !original.source().is_poll() {
                let rows = (0..original.records().len()).map(|row| original.reference(row));
                let rows = rows.collect::<Result<Vec<_>>>()?;
                if !original.is_read_complete()
                    || !episode.matches_recovery_header(proof, original.source(), capture, None)
                    || !episode.is_absent_from(&rows)
                {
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
    if let Some(contradicted) = episode.is_contradicted_by(reference, source, &row.record) {
        return Ok(!contradicted);
    }
    if let Some(report) = &episode.report
        && report.prerequisite() == Some(reference)
    {
        // Without the report, nothing is said with this row on its account.
        if let Some((original, position)) = or_nothing(originals.resolve(report.evidence()))? {
            let primary = (original.source(), &original.records()[position].row().record);
            return Ok(episode.report_matches_prerequisite(primary, (source, &row.record)));
        }
    }
    if primary.is_some() || source.can_show(episode) {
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
        if focus.is_nominated_by(source, &DiagnosticOriginalRow { reference, record: &row.record }) {
            return Ok(true);
        }
    }
    if let Some(report) = &episode.report
        && report.definitions().contains(reference)
    {
        let measured = report.references().filter(|entry| !report.definitions().contains(entry));
        let measured =
            measured.map(|entry| or_nothing(originals.resolve(entry))).collect::<Result<Option<Vec<_>>>>()?;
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
    let Batch { revisions, explanations, refused, earlier } = batch;
    let primary = replay.selection.primary();
    let history = crate::retained_synthesis::incident_history::explain_revisions(
        revisions.entries(),
        revisions.is_read_complete(),
    )?;
    let database = IncidentDatabaseSelector::of(&primary.source().target)?;
    let polls = replay.polls.iter().flat_map(|page| &page.kept).map(|wait| wait.capture.clone());
    let others = explanations.other_answers().iter().flat_map(|other| other.case.captures());
    let kept: Vec<_> = polls.chain(others).collect();
    let mut output = Vec::with_capacity(history.entries.len());
    let mut without_a_part = Vec::new();
    for entry in history.entries.into_iter().filter(|entry| !earlier.says_nothing_new(&entry.revision_id)) {
        let original = entry.original.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let revision = revisions.resolve(original)?;
        let episode = &revision.episode;
        let own = refused.get(&revision.id).map(|captures| explanations.refusing(captures.clone()));
        let answered = own.as_ref().unwrap_or(explanations).for_replay(replay, episode)?;
        let Answered { explained, earlier, history, interval, trouble, mut refused } = answered;
        let JudgedExplanation { explanation, verdict } = explained;
        let engine = replay.engine.id();
        let mut incident = explanation.finish(verdict, engine, entry, description, database.clone(), interval)?;
        incident.trouble = trouble;
        // Which statement comes first is known only now.
        match usable(history.map(|history| history.waits_of(&incident.case)).transpose())? {
            Ok(Some(waits)) if !waits.is_empty() => incident.case.impact.shares = waits,
            Ok(_) => {}
            Err(reason) => {
                incident.add_limit(CasePart::QueryHistory.missing(&reason));
                refused.push(reason);
            }
        }
        let refused = refused.into_iter().map(|error| RefusedEvidence { incident: episode.id.clone(), error });
        without_a_part.extend(refused);
        incident.case.name_kept(&kept);
        if let Some(earlier) = earlier {
            incident.take_over_from(earlier, description);
        }
        incident.redact_for_grammar(replay.engine.owner().grammar())?;
        output.push(incident);
    }
    Ok((worst_first(output), without_a_part))
}

/// If there is no room for all of them, the first ones are saved.
fn worst_first(incidents: Vec<DerivedIncident>) -> Vec<DerivedIncident> {
    let mut ranked: Vec<_> = incidents.into_iter().map(|incident| (incident.ranked(), incident)).collect();
    ranked.sort_by(|(one, _), (other, _)| one.compare(other));
    ranked.into_iter().map(|(_, incident)| incident).collect()
}

#[cfg(test)]
pub(super) mod tests;
