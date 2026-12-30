//! Admission decisions append revisions through the existing offline CAS owner, without replaying a baseline.

use super::store::{Judged, QuarantinedInput, Rejected, rule_broken};
use super::*;
use crate::collector::outbox::{Files, is_missing};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
#[cfg(any(test, feature = "test-support"))]
use culprit_protocol::DiagnosticAnalysisStatus;
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticCaptureRef, DiagnosticEvidenceRef, capture_id,
    collector_fleet::DiagnosticAnalysisIssue, diagnostic_revision::RevisionSignal,
};

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn set_analysis(
    outbox: &mut Outbox,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    status: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
) -> Result<()> {
    update_analysis(outbox, parent, episode_id, AnalysisChange::Unfocused { status, issue }).await.map(drop)
}

/// Write down in its incident what became of a question. False if the incident can't take it. Then the refusal is
/// counted, and nothing says any more that this happened, so whoever has more to lose than the note has to act on it.
pub(crate) async fn record_investigation(outbox: &mut Outbox, event: DiagnosticInvestigationEvent) -> Result<bool> {
    let parent = event.intent.focus.parent().clone();
    let episode_id = event.intent.episode_id.clone();
    update_analysis(outbox, &parent, &episode_id, AnalysisChange::Investigation(Box::new(event))).await
}

pub(crate) async fn defer_question(
    outbox: &mut Outbox,
    intent: &DiagnosticInvestigationIntent,
    issue: DiagnosticAnalysisIssue,
) -> Result<()> {
    update_analysis(
        outbox,
        intent.focus.parent(),
        &intent.episode_id,
        AnalysisChange::Deferred { question: Box::new(intent.focus.clone()), issue },
    )
    .await
    .map(drop)
}

/// Say in its incident why nobody asks this question, once. None is the incident's general question. `sample` is the
/// input that the incidents of this database were last changed with. What the question is about may be gone, so this
/// doesn't read it. False if that is no news to the incident, or if it can't take the reason now.
pub(crate) async fn leave_unasked(
    outbox: &mut Outbox,
    sample: &DiagnosticCaptureRef,
    episode: &DiagnosticEpisode,
    followup: Option<&SourceReadFocus>,
    issue: DiagnosticAnalysisIssue,
) -> Result<bool> {
    let known = match followup {
        Some(focus) => episode.source_reads.get_focus(focus).and_then(|stage| stage.state.issue()),
        None => episode.issue.as_ref(),
    };
    if !issue.is_news(known) {
        return Ok(false);
    }
    let at = culprit_collector::clock::now().to_rfc3339();
    // One that its rules refuse is refused below, where the refusal is counted.
    if matches!(episode.leave_unasked(followup, issue.clone(), &at), Ok(None)) {
        return Ok(false);
    }
    let followup = followup.cloned();
    revise(outbox, sample, episode, move |episode| episode.leave_unasked(followup.as_ref(), issue, &at)).await
}

/// Say in its incident that its engine has nothing to ask about it. False if the incident can't take it now.
pub(crate) async fn close_general_question(
    outbox: &mut Outbox,
    sample: &DiagnosticCaptureRef,
    episode: &DiagnosticEpisode,
) -> Result<bool> {
    let at = culprit_collector::clock::now().to_rfc3339();
    if matches!(episode.close_general_question(&at), Ok(None)) {
        return Ok(false);
    }
    revise(outbox, sample, episode, move |episode| episode.close_general_question(&at)).await
}

/// Change an incident without an attempt to ask anything. False if it can't take the change now.
async fn revise(
    outbox: &mut Outbox,
    sample: &DiagnosticCaptureRef,
    episode: &DiagnosticEpisode,
    change: impl FnOnce(&DiagnosticEpisode) -> Result<Option<DiagnosticRevision>> + Send + 'static,
) -> Result<bool> {
    // The next poll brings another sample.
    let Some(sample) = sample_for(outbox, episode, sample).await? else { return Ok(false) };
    let refused = outbox
        .files
        .run(|| {
            let episode_id = episode.id.clone();
            move |files| {
                files.finish_leftovers()?;
                let input = files.diagnostic_input(&sample.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
                let changed = commit_revision(files, &input, &episode_id, change);
                lose_only_the_change(&input, &episode_id, changed)
            }
        })
        .await?;
    let saved = refused.is_none();
    report(outbox, refused);
    Ok(saved)
}

/// The sample that a decision about this incident is saved with. The answer to a question changes only the incident that
/// it was asked for. When such an answer came last, the sample that saw this incident last takes its place.
async fn sample_for(
    outbox: &mut Outbox,
    episode: &DiagnosticEpisode,
    last: &DiagnosticCaptureRef,
) -> Result<Option<DiagnosticCaptureRef>> {
    for sample in [last, &episode.latest.capture_ref()] {
        let held = outbox.hold_diagnostic_input(sample, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if let Some(input) = held
            && input.investigation_intent()?.is_none()
        {
            return Ok(Some(input.parent));
        }
    }
    Ok(None)
}

enum AnalysisChange {
    Investigation(Box<DiagnosticInvestigationEvent>),
    Deferred {
        question: Box<DiagnosticFocus>,
        issue: DiagnosticAnalysisIssue,
    },
    #[cfg(any(test, feature = "test-support"))]
    Unfocused {
        status: DiagnosticAnalysisStatus,
        issue: Option<DiagnosticAnalysisIssue>,
    },
}

impl AnalysisChange {
    fn revision(self, episode: &DiagnosticEpisode, at: &str) -> Result<Option<DiagnosticRevision>> {
        match self {
            Self::Investigation(event) => episode.record_investigation(*event, at),
            Self::Deferred { question, issue } => episode.defer_question(&question, issue, at),
            #[cfg(any(test, feature = "test-support"))]
            Self::Unfocused { status, issue } => {
                if !episode.source_reads.is_empty() || !episode.analysis.needs_work() {
                    return Ok(None);
                }
                let mut next = episode.clone();
                next.analysis = status;
                next.issue = issue;
                DiagnosticRevision::between(Some(episode), next, at)
            }
        }
    }
}

/// The read, the change and the commit share one lock. An archive acknowledgement between them would drop pointers
/// that the commit compares. False if the incident can't take the change.
async fn update_analysis(
    outbox: &mut Outbox,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: AnalysisChange,
) -> Result<bool> {
    let refused = outbox
        .files
        .run(|| {
            let parent = parent.clone();
            let episode_id = episode_id.to_owned();
            move |files| change_incident(files, &parent, &episode_id, change)
        })
        .await?;
    let saved = refused.is_none();
    report(outbox, refused);
    Ok(saved)
}

pub(super) fn report(outbox: &mut Outbox, refused: Option<Refused>) {
    if let Some((connection, target, refusal)) = refused {
        outbox.refused_diagnosis(&connection, &target, refusal);
    }
}

/// The connection, its database and why nothing was saved.
pub(super) type Refused = (String, CollectionTarget, DiagnosisRefusal);

/// A change that breaks a rule or finds no room is lost and counted. Its incident stays as it was, and everything else
/// goes on. Damage to what is saved still ends the run.
pub(super) fn lose_only_the_change(
    input: &DiagnosticInput,
    incident: &str,
    changed: std::result::Result<(), Unsaved>,
) -> Result<Option<Refused>> {
    let incident = incident.to_owned();
    let refusal = match changed {
        Ok(()) => return Ok(None),
        Err(Unsaved::NoRoom) => {
            let episode = input.previous_episode(&incident);
            let kind = episode.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?.signal.opened_by();
            DiagnosisRefusal::NoRoom { incident, opened_by: kind.to_owned() }
        }
        Err(Unsaved::Rejected(Rejected::Failed(error))) if !is_missing(&error) => return Err(error),
        // It breaks a rule, or a record that it is checked against is damaged by now.
        Err(Unsaved::Rejected(Rejected::Rule(error) | Rejected::Failed(error))) => {
            DiagnosisRefusal::Incident { incident, rule: DiagnosisRefusal::rule_of(&error) }
        }
    };
    Ok(Some((input.connection.clone(), input.source.target.clone(), refusal)))
}

fn change_incident(
    files: &mut Files,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: AnalysisChange,
) -> Result<Option<Refused>> {
    files.finish_leftovers()?;
    let id = &parent.capture.observation_id;
    let input = match files.diagnostic_input(id, DIAGNOSTIC_CONTROLLER_VERSION) {
        // The change is checked against its record, and nobody can read that any more.
        Err(error) if is_missing(&error) => {
            let Some(QuarantinedInput { connection, target, rule, .. }) = files.quarantined_input(id)? else {
                return Err(error);
            };
            let refusal = DiagnosisRefusal::Incident { incident: episode_id.to_owned(), rule };
            return Ok(Some((connection, target, refusal)));
        }
        input => input?,
    };
    #[cfg(any(test, feature = "test-support"))]
    if matches!(change, AnalysisChange::Unfocused { .. }) {
        // A test wants to see the rule itself.
        return Ok(apply(files, &input, parent, episode_id, change).map(|()| None)?);
    }
    let changed = apply(files, &input, parent, episode_id, change);
    lose_only_the_change(&input, episode_id, changed)
}

fn apply(
    files: &mut Files,
    input: &DiagnosticInput,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: AnalysisChange,
) -> std::result::Result<(), Unsaved> {
    check_parent(files, input, parent, episode_id, &change)?;
    commit_revision(files, input, episode_id, |episode| {
        change.revision(episode, &culprit_collector::clock::now().to_rfc3339())
    })
}

/// Whether the incident may be changed with this record. It has nothing to say about one that is over.
fn check_parent(
    files: &mut Files,
    input: &DiagnosticInput,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: &AnalysisChange,
) -> Judged<()> {
    if input.parent != parent.capture_ref() {
        return Err(rule_broken!(DeliveryProblem::Integrity.error()));
    }
    let row = input
        .rows
        .iter()
        .find(|row| row.reference == *parent)
        .ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?;
    let episodes = input.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
    let Some(episode) = episodes.into_iter().find(|episode| episode.id == episode_id) else { return Ok(()) };
    // Whatever no poll shows is saved with the poll that its read was for.
    let is_from_read = files.verify_built_from(&episode.signal)?.is_some();
    if is_from_read && episode.signal.seen_by_read().is_none_or(|seen| seen.request != parent) {
        return Err(rule_broken!(DeliveryProblem::Integrity.error()));
    }
    let matches_parent = match change {
        AnalysisChange::Investigation(event) => event.intent.matches_parent_record(&input.source, &row.row),
        AnalysisChange::Deferred { question, .. } => match question.as_ref() {
            DiagnosticFocus::RecordedExecution { focus } => {
                RecordedExecutionFocus::from_record(&input.source, &row.row, parent).as_ref() == Some(focus.as_ref())
            }
            DiagnosticFocus::SourceRead { focus } => focus.matches_original(&input.source, &row.row),
            _ => row
                .row
                .record
                .activity_observation()
                .is_some_and(|point| question.matches_parent(&input.source, point, parent)),
        },
        #[cfg(any(test, feature = "test-support"))]
        AnalysisChange::Unfocused { .. } => {
            is_from_read
                || matches!(
                    episode.plan_focus(
                        &input.source,
                        row.row
                            .record
                            .activity_observation()
                            .ok_or_else(|| rule_broken!(DeliveryProblem::Integrity.error()))?,
                        parent
                    )?,
                    DiagnosticFocusPlan::Ready(_)
                )
        }
    };
    if !matches_parent {
        return Err(rule_broken!(DeliveryProblem::Integrity.error()));
    }
    Ok(())
}

/// Nothing is saved when the incident is over, or says the same already.
pub(super) fn commit_revision(
    files: &mut Files,
    input: &DiagnosticInput,
    episode_id: &str,
    revise: impl FnOnce(&DiagnosticEpisode) -> Result<Option<DiagnosticRevision>>,
) -> std::result::Result<(), Unsaved> {
    let Some(mut checkpoint) = input.checkpoint.clone() else { return Ok(()) };
    let Some(episode) = checkpoint.episodes.iter_mut().find(|episode| episode.id == episode_id) else {
        return Ok(());
    };
    let Some(revision) = revise(episode).map_err(Rejected::Rule)? else { return Ok(()) };
    *episode = revision.episode.clone();
    commit_revisions(files, input, checkpoint, vec![revision])
}

/// `checkpoint` has the incidents as these revisions leave them.
pub(super) fn commit_revisions(
    files: &mut Files,
    input: &DiagnosticInput,
    mut checkpoint: DiagnosticCheckpoint<DiagnosticEpisode>,
    revisions: Vec<DiagnosticRevision>,
) -> std::result::Result<(), Unsaved> {
    let Some(first) = revisions.first() else { return Ok(()) };
    checkpoint.input = input.parent.clone();
    checkpoint.episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
    let changed = revisions.iter().map(|revision| revision.id.as_str()).collect::<Vec<_>>();
    let step_id = capture_id(&("diagnostic-admission-analysis-v2", changed, &input.parent))?;
    let analyzed_at = first.analyzed_at.clone();
    let update = DiagnosticUpdate { historical_episodes: vec![], step_id, analyzed_at, revisions, checkpoint };
    files.commit_change(input, update)
}
