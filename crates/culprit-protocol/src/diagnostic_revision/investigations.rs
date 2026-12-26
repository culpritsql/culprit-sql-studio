//! Immutable owner events describe admission and attempt history; they never approve native source work.
use super::FocusIntent;
use crate::{
    CollectionTarget, DiagnosticAnalysisStatus, DiagnosticCaptureRef, SourceWorkState, capture_digest, capture_id,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
    invalid_page,
    source_read::ObservationOrdinal,
};
use culprit_model::{Result, error_detail::CollectionStop, valid_digest};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// After a refusal the collector may ask the same question again. After any other stop it doesn't.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub enum DiagnosticInvestigationOutcome {
    Admitted,
    Stopped {
        issue: DiagnosticAnalysisIssue,
    },
    Refused {
        issue: DiagnosticAnalysisIssue,
    },
    Captured {
        capture: DiagnosticCaptureRef,
        /// How often the follow-up found what it looked for in this incident. None if its report says it, or if the
        /// read didn't see everything.
        found: Option<u32>,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub struct DiagnosticInvestigationEvent<Intent> {
    pub intent: Box<Intent>,
    pub attempt: Option<DiagnosticAttemptReceipt>,
    /// Explicit owner settlement. Neither elapsed time nor an error category establishes native quiescence.
    pub source_work: SourceWorkState,
    pub outcome: DiagnosticInvestigationOutcome,
}

impl DiagnosticInvestigationOutcome {
    /// The stage of a source read whose attempt began or stopped. A stored result says nothing until it is an answer.
    pub fn source_read_state<Answer>(&self) -> Option<crate::source_read::SourceReadStageState<Answer>> {
        use crate::source_read::SourceReadStageState;
        Some(match self {
            Self::Admitted => SourceReadStageState::Collecting,
            Self::Captured { .. } => return None,
            Self::Stopped { issue } => SourceReadStageState::Stopped { issue: issue.clone() },
            Self::Refused { issue } => SourceReadStageState::Refused { issue: issue.clone() },
        })
    }

    pub fn captured(&self) -> Option<&DiagnosticCaptureRef> {
        match self {
            Self::Captured { capture, .. } => Some(capture),
            Self::Admitted | Self::Stopped { .. } | Self::Refused { .. } => None,
        }
    }
}

impl<Intent: FocusIntent> DiagnosticInvestigationEvent<Intent> {
    pub fn is_valid(&self) -> bool {
        if !self.intent.is_valid() || self.attempt.as_ref().is_some_and(|attempt| !attempt.is_valid()) {
            return false;
        }
        match &self.outcome {
            DiagnosticInvestigationOutcome::Admitted => {
                self.attempt.is_none() && self.source_work == SourceWorkState::NotStarted
            }
            DiagnosticInvestigationOutcome::Stopped { .. } | DiagnosticInvestigationOutcome::Refused { .. } => {
                match self.source_work {
                    SourceWorkState::NotStarted | SourceWorkState::Unconfirmed => true,
                    SourceWorkState::Quiescent => self.attempt.is_some(),
                    SourceWorkState::Active => false,
                }
            }
            DiagnosticInvestigationOutcome::Captured { capture, .. } => {
                self.source_work == SourceWorkState::Quiescent
                    && capture.is_valid()
                    && self.attempt.as_ref().is_some_and(|attempt| {
                        attempt.capture == capture.capture
                            && attempt.manifest_sha256.as_deref() == Some(capture.manifest_sha256.as_str())
                    })
            }
        }
    }

    /// Names the event by its accounting, outcome, attempt and the complete admitted intent.
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        crate::capture_id(&("diagnostic-investigation-event-v1", self))
    }

    /// The preceding episode owns the question. The successor must retain the outcome of that exact attempt.
    pub(super) fn recorded_on(&self, episode: &Intent::Episode) -> bool {
        self.matches_episode(episode) && self.intent.accepts_outcome(episode, &self.outcome)
    }

    /// A newer revision can still owe an earlier question, including after native symptom recovery.
    /// The caller independently authenticates the original row and the selected source's cost artifact.
    pub fn matches_episode(&self, episode: &Intent::Episode) -> bool {
        self.is_valid() && self.intent.accepts_episode(episode)
    }
}

pub enum QuestionStage<Selector, Question> {
    Native(Selector),
    SourceRead { question: Question, observation: ObservationOrdinal },
}

pub fn question_stage_key<Selector: Serialize, Question: Serialize>(
    episode_id: &str,
    question: QuestionStage<Selector, Question>,
    target: &CollectionTarget,
) -> Result<String> {
    if !valid_digest(episode_id) {
        return Err(culprit_model::locate_error!(invalid_page()));
    }
    match question {
        QuestionStage::Native(selector) => {
            capture_digest(&("diagnostic-question-stage-v3", episode_id, selector, target.telemetry_id()?))
        }
        QuestionStage::SourceRead { question, observation } => match observation {
            ObservationOrdinal::Initial => {
                capture_digest(&("diagnostic-source-question-stage-v1", episode_id, question, target.telemetry_id()?))
            }
            ObservationOrdinal::Continuation => capture_digest(&(
                "diagnostic-source-question-continuation-v1",
                episode_id,
                question,
                target.telemetry_id()?,
            )),
        },
    }
}

/// The exact original capture and execution target identify the stage across revisions and restarts.
pub fn population_stage_key<Selector: Serialize>(
    selector: &Selector,
    requires_original_population: bool,
    original: &DiagnosticCaptureRef,
    execution_target: &CollectionTarget,
) -> Result<String> {
    if !requires_original_population || !original.is_valid() {
        return Err(culprit_model::locate_error!(invalid_page()));
    }
    capture_id(&("diagnostic-activity-population-stage-v1", original, selector, execution_target.telemetry_id()?))
}

/// A recorded execution that has aged out cannot be collected again by retrying the same question.
pub fn record_investigation_attempt<Intent: FocusIntent + Clone>(
    intent: &Intent,
    is_recorded_execution: bool,
    attempt: Option<DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
    outcome: DiagnosticInvestigationOutcome,
) -> Result<DiagnosticInvestigationEvent<Intent>> {
    let outcome = match (is_recorded_execution, outcome) {
        (
            true,
            DiagnosticInvestigationOutcome::Stopped {
                issue: DiagnosticAnalysisIssue::SourceUnavailable { stopped: Some(CollectionStop::RetentionGap), .. },
            },
        ) => DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::NativeContextGone },
        (_, outcome) => outcome,
    };
    let event = DiagnosticInvestigationEvent { intent: Box::new(intent.clone()), attempt, source_work, outcome };
    event.is_valid().then_some(event).ok_or_else(|| culprit_model::locate_error!(invalid_page()))
}

/// A retained execution is itself the answer. Other captures still need analysis of their original rows.
/// `known` is why it had no answer so far.
pub fn primary_investigation_progress(
    is_recorded_execution: bool,
    outcome: &DiagnosticInvestigationOutcome,
    known: Option<&DiagnosticAnalysisIssue>,
) -> (DiagnosticAnalysisStatus, Option<DiagnosticAnalysisIssue>) {
    match (is_recorded_execution, outcome) {
        (true, DiagnosticInvestigationOutcome::Stopped { issue: DiagnosticAnalysisIssue::NativeContextGone }) => {
            (DiagnosticAnalysisStatus::Unresolved, Some(DiagnosticAnalysisIssue::NativeContextGone))
        }
        (true, DiagnosticInvestigationOutcome::Captured { .. }) => (DiagnosticAnalysisStatus::Analyzed, None),
        (_, DiagnosticInvestigationOutcome::Stopped { issue } | DiagnosticInvestigationOutcome::Refused { issue }) => {
            (DiagnosticAnalysisStatus::Deferred, Some(issue.clone()))
        }
        (_, DiagnosticInvestigationOutcome::Admitted | DiagnosticInvestigationOutcome::Captured { .. }) => {
            (DiagnosticAnalysisStatus::Collecting, DiagnosticAnalysisIssue::while_asked(known))
        }
    }
}
