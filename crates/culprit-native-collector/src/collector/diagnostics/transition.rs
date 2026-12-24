//! Admission decisions append revisions through the existing offline CAS owner, without replaying a baseline.

use super::*;
use crate::collector::outbox::Files;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
#[cfg(any(test, feature = "test-support"))]
use culprit_protocol::DiagnosticAnalysisStatus;
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticEvidenceRef, capture_digest, collector_fleet::DiagnosticAnalysisIssue,
};

#[cfg(any(test, feature = "test-support"))]
pub(crate) async fn set_analysis(
    outbox: &mut Outbox,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    status: DiagnosticAnalysisStatus,
    issue: Option<DiagnosticAnalysisIssue>,
) -> Result<()> {
    update_analysis(outbox, parent, episode_id, AnalysisChange::Unfocused { status, issue }).await
}

pub(crate) async fn record_investigation(outbox: &mut Outbox, event: DiagnosticInvestigationEvent) -> Result<()> {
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
}

pub(crate) async fn set_source_read_issue(
    outbox: &mut Outbox,
    focus: &SourceReadFocus,
    episode_id: &str,
    issue: DiagnosticAnalysisIssue,
) -> Result<()> {
    let question = Box::new(DiagnosticFocus::SourceRead { focus: Box::new(focus.clone()) });
    update_analysis(outbox, &focus.basis, episode_id, AnalysisChange::Deferred { question, issue }).await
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
/// that the commit compares.
async fn update_analysis(
    outbox: &mut Outbox,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: AnalysisChange,
) -> Result<()> {
    let refused = outbox
        .files
        .run(|| {
            let parent = parent.clone();
            let episode_id = episode_id.to_owned();
            move |files| change_incident(files, &parent, &episode_id, change)
        })
        .await?;
    if let Some((connection, target, refusal)) = refused {
        outbox.refused_diagnosis(&connection, &target, refusal);
    }
    Ok(())
}

/// The connection, its database and why nothing was saved.
type Refused = (String, CollectionTarget, DiagnosisRefusal);

fn change_incident(
    files: &mut Files,
    parent: &DiagnosticEvidenceRef,
    episode_id: &str,
    change: AnalysisChange,
) -> Result<Option<Refused>> {
    files.finish_leftovers()?;
    let input = files.diagnostic_input(&parent.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
    if input.parent != parent.capture_ref() {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let row = input
        .rows
        .iter()
        .find(|row| row.reference == *parent)
        .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
    let Some(mut checkpoint) = input.checkpoint.clone() else { return Ok(None) };
    let Some(episode) = checkpoint.episodes.iter_mut().find(|episode| episode.id == episode_id) else {
        return Ok(None);
    };
    let task_question = if let Some(task) = episode.signal.task_point() {
        if task.parent != parent {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let (source, native) = files.diagnostic_reference(task.page)?;
        let plan = plan_page_task_holder_focus(&source, &native.record, task.page, &input.activity_frame()?)?;
        match plan {
            DiagnosticFocusPlan::Ready(focus) => Some(focus),
            _ => return Err(locate_error!(DeliveryProblem::Integrity.error())),
        }
    } else {
        None
    };
    if task_question.as_ref().is_some_and(|focus| !episode.matches_focus(focus)) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let matches_parent = match &change {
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
            task_question.is_some()
                || matches!(
                    episode.plan_focus(
                        &input.source,
                        row.row
                            .record
                            .activity_observation()
                            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?,
                        parent
                    )?,
                    DiagnosticFocusPlan::Ready(_)
                )
        }
    };
    if !matches_parent {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let revision = change.revision(episode, &culprit_collector::clock::now().to_rfc3339())?;
    let Some(revision) = revision else {
        return Ok(None);
    };
    *episode = revision.episode.clone();
    checkpoint.input = input.parent.clone();
    checkpoint.episodes.retain(DiagnosticEpisode::retained_in_checkpoint);
    let step_id = capture_digest(&("diagnostic-admission-analysis-v1", &revision.id, &input.parent))?;
    let update = DiagnosticUpdate {
        historical_episodes: vec![],
        step_id,
        analyzed_at: revision.analyzed_at.clone(),
        revisions: vec![revision],
        checkpoint,
    };
    let refused = files.commit_change(&input, update)?;
    Ok(refused.map(|refusal| (input.connection, input.source.target, refusal)))
}
