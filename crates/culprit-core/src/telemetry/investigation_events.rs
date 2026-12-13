//! Immutable owner events describe admission and attempt history; they never approve native source work.
#[cfg(test)]
export_bindings!(DiagnosticInvestigationOutcome, DiagnosticInvestigationEvent,);

use super::diagnostics::digest_value;
use super::{Deserialize, DiagnosticEpisode, DiagnosticInvestigationIntent, Result, Serialize, TS};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::{DiagnosticCaptureRef, SourceWorkState, collector_fleet::DiagnosticAnalysisIssue};

use culprit_protocol::collector_fleet::DiagnosticAttemptReceipt;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub enum DiagnosticInvestigationOutcome {
    Admitted,
    Stopped { issue: DiagnosticAnalysisIssue },
    Captured { capture: DiagnosticCaptureRef },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct DiagnosticInvestigationEvent {
    pub intent: Box<DiagnosticInvestigationIntent>,
    pub attempt: Option<DiagnosticAttemptReceipt>,
    /// Explicit owner settlement. Neither elapsed time nor an error category establishes native quiescence.
    pub source_work: SourceWorkState,
    pub outcome: DiagnosticInvestigationOutcome,
}

impl DiagnosticInvestigationEvent {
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
        digest_value(&("diagnostic-investigation-event-v1", self))
    }

    /// A newer revision can still owe an earlier question, including after native symptom recovery.
    /// The caller independently authenticates the original row and the selected source's cost artifact.
    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        self.is_valid() && self.intent.matches_episode(episode)
    }
}
