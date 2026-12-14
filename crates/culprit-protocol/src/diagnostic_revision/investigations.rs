//! Immutable owner events describe admission and attempt history; they never approve native source work.
use super::FocusIntent;
use crate::{
    DiagnosticCaptureRef, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
};
use culprit_model::{Result, error_detail::CollectionStop};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model,id=culprit_model::EngineId)]
pub enum DiagnosticInvestigationOutcome {
    Admitted,
    Stopped { issue: DiagnosticAnalysisIssue },
    Captured { capture: DiagnosticCaptureRef },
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
    /// Before interpreting a retained answer, a source read records only the attempt's native result.
    pub fn source_read_state<Answer>(&self) -> crate::source_read::SourceReadStageState<Answer> {
        use crate::source_read::SourceReadStageState;
        match self {
            Self::Admitted => SourceReadStageState::Collecting,
            Self::Captured { capture } => SourceReadStageState::Captured { capture: capture.clone() },
            Self::Stopped { issue } => SourceReadStageState::Stopped { issue: issue.clone() },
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
            DiagnosticInvestigationOutcome::Stopped { .. } => match self.source_work {
                SourceWorkState::NotStarted | SourceWorkState::Unconfirmed => true,
                SourceWorkState::Quiescent => self.attempt.is_some(),
                SourceWorkState::Active => false,
            },
            DiagnosticInvestigationOutcome::Captured { capture } => {
                self.source_work == SourceWorkState::Quiescent
                    && capture.is_valid()
                    && self.attempt.as_ref().is_some_and(|attempt| {
                        attempt.capture == capture.capture
                            && attempt.manifest_sha256.as_deref() == Some(capture.manifest_sha256.as_str())
                    })
            }
        }
    }

    /// Exact immutable identity, including native accounting, outcome, attempt and the complete admitted intent.
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        crate::capture_digest(&("diagnostic-investigation-event-v1", self))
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
