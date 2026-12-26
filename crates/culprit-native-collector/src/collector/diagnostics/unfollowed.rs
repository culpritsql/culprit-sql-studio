//! What it costs an incident that its step breaks a rule of Culprit or finds no room: only that step. The other
//! incidents of the diagnosis have theirs. If a few samples in a row break a rule, nobody follows this incident any
//! more, so none stays open for ever with nothing new in it. One without room is tried again with each sample. The same
//! step ends the incidents whose trouble no read has shown for long.
use super::transition::{commit_revision, lose_only_the_change};
use super::*;
use crate::collector::outbox::Files;
use culprit_checks::following;
use culprit_protocol::diagnostic_revision::RevisionSignal;
use std::collections::BTreeMap;

/// Takes the steps of these incidents out of the diagnosis and names the incidents. An error is about the content of
/// the diagnosis, which nobody can save then.
pub(super) fn leave_out(
    input: &DiagnosticInput,
    diagnosis: &mut Diagnosis,
    refused: &BTreeMap<String, StepRefused>,
) -> Result<()> {
    let steps = &diagnosis.update.revisions;
    for (incident, why) in refused {
        let step = steps.iter().find(|step| step.episode.id == *incident);
        let kind = step.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?.episode.signal.opened_by();
        let refusal = match why {
            // It couldn't even take that its question is over.
            _ if is_missed(&diagnosis.refusals, incident) => stays_as_it_was(incident, &why.clone().into()),
            StepRefused::Rule(error) => DiagnosisRefusal::unfollowed(incident.clone(), kind, error),
            StepRefused::NoRoom => DiagnosisRefusal::NoRoom { incident: incident.clone(), opened_by: kind.to_owned() },
        };
        diagnosis.refusals.insert(refusal);
    }
    let incidents = refused.keys().cloned().collect();
    diagnosis.update = diagnosis.update.clone().without(input.checkpoint.as_ref(), &incidents)?;
    Ok(())
}

/// The question that this input answers ends, also if its incident doesn't take the answer. Another read would bring
/// the same.
pub(super) fn end_question(input: &DiagnosticInput, diagnosis: &mut Diagnosis) -> Result<()> {
    let Some(intent) = input.investigation_intent()? else { return Ok(()) };
    let Diagnosis { update, refusals, .. } = diagnosis;
    let asker = &intent.episode_id;
    let has_a_step = update.revisions.iter().any(|revision| revision.episode.id == *asker);
    let couldnt_end = refusals
        .iter()
        .any(|refusal| matches!(refusal, DiagnosisRefusal::Incident { incident, .. } if incident == asker));
    if has_a_step || couldnt_end || !is_missed(refusals, asker) {
        return Ok(());
    }
    let open = input.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
    let Some(episode) = open.into_iter().find(|episode| episode.id == *asker) else { return Ok(()) };
    match episode.leave_unanswered(intent, &input.parent, update.analyzed_at.as_str()) {
        Ok(Some(ended)) => *update = update.clone().with(ended)?,
        Ok(None) => {}
        Err(error) => _ = refusals.insert(stays_as_it_was(asker, &error)),
    }
    Ok(())
}

fn is_missed(refusals: &BTreeSet<DiagnosisRefusal>, id: &str) -> bool {
    refusals.iter().any(|refusal| refusal.missed_incident() == Some(id))
}

fn stays_as_it_was(incident: &str, error: &Error) -> DiagnosisRefusal {
    DiagnosisRefusal::Incident { incident: incident.to_owned(), rule: DiagnosisRefusal::rule_of(error) }
}

/// Counts whose step broke a rule, now that the diagnosis is saved, and ends those that nobody can follow. One without
/// room isn't counted, and its count doesn't start again either. Then it ends those that this sample was the last one
/// to look for. Returns everything that the diagnosis misses.
pub(super) fn give_up(
    files: &mut Files,
    input: &DiagnosticInput,
    diagnosis: Diagnosis,
) -> Result<BTreeSet<DiagnosisRefusal>> {
    let Diagnosis { update, mut refusals, .. } = diagnosis;
    let refused = refusals.iter().filter_map(|refusal| match refusal {
        DiagnosisRefusal::Unfollowed { incident, rule, .. } => Some((incident.clone(), rule.clone())),
        _ => None,
    });
    let refused = refused.collect::<BTreeMap<_, _>>();
    // An answer to a question isn't a sample that the incident goes on with.
    let went_on = update.revisions.iter().map(|revision| &revision.episode).filter(|episode| {
        let before = input.previous_episode(&episode.id);
        !refused.contains_key(&episode.id) && before.is_none_or(|before| !episode.only_changed_questions(before))
    });
    let went_on = went_on.map(|episode| episode.id.as_str()).collect();
    let open = update.checkpoint.episodes.iter().filter(|episode| !episode.lifecycle.has_ended());
    let open = open.map(|episode| (episode.id.as_str(), episode)).collect::<BTreeMap<_, _>>();
    let database = update.checkpoint.target.telemetry_id()?;
    let counted = files.refused_in_a_row.count(database, &open.keys().copied().collect(), &went_on, refused.keys());
    let at = &update.analyzed_at;
    let mut end =
        |incident: &str, step: &dyn Fn(&DiagnosticEpisode) -> Result<Option<DiagnosticRevision>>| -> Result<()> {
            let input = files.diagnostic_input(&input.parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
            let ended = commit_revision(files, &input, incident, step);
            refusals.extend(lose_only_the_change(&input, incident, ended)?.map(|(_, _, refusal)| refusal));
            Ok(())
        };
    for (incident, times) in counted {
        let (Some(episode), Some(rule)) = (open.get(incident.as_str()), refused.get(&incident)) else { continue };
        if following::stops(times, episode.earlier.as_ref(), at) {
            end(&incident, &|episode| episode.stop_following(rule.clone(), at))?;
        }
    }
    for (incident, _) in open.iter().filter(|(_, episode)| episode.is_unseen_for_long()) {
        end(incident, &|episode| episode.stop_observing(at.as_str()))?;
    }
    Ok(refusals)
}
