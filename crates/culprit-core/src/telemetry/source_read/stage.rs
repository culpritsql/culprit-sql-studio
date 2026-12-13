//! One immutable question focus owns its finite state transitions.
use super::mysql::MysqlPrerequisiteReceipts;
use super::{Deserialize, Result, Serialize, SourceReadAnswer, SourceReadFocus, SourceReadPrerequisite, TS, invalid};
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{ActivityCondition, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue};

/// Only the implemented transaction metadata question can own one later observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::telemetry) enum ObservationOrdinal {
    Initial,
    Continuation,
}
impl SourceReadFocus {
    pub(in crate::telemetry) fn observation_ordinal(&self) -> ObservationOrdinal {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) if proof.continuation().is_some() => {
                ObservationOrdinal::Continuation
            }
            _ => ObservationOrdinal::Initial,
        }
    }
    /// One identity owner serves model transitions and durable scheduler deduplication.
    pub fn stage_key(&self, episode_id: &str) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        crate::telemetry::investigations::question_stage_key(
            episode_id,
            crate::telemetry::investigations::QuestionStage::SourceRead {
                question: self.question,
                observation: self.observation_ordinal(),
            },
            &self.target,
        )
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct SourceReadStage {
    pub focus: SourceReadFocus,
    pub state: SourceReadStageState,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub enum SourceReadStageState {
    Pending,
    Deferred { issue: DiagnosticAnalysisIssue },
    Collecting,
    Captured { capture: DiagnosticCaptureRef },
    Answered { answer: Box<SourceReadAnswer> },
    Recovered,
    Stopped { issue: DiagnosticAnalysisIssue },
}
impl SourceReadStage {
    pub fn is_valid(&self) -> bool {
        self.focus.is_valid()
            && match &self.state {
                SourceReadStageState::Answered { answer } => answer.matches_focus(&self.focus),
                SourceReadStageState::Captured { capture } => {
                    !self.focus.retains_result_rows()
                        && capture.is_valid()
                        && capture.capture != self.focus.basis.capture
                        && capture.source_scope_id != self.focus.basis.source_scope_id
                }
                SourceReadStageState::Recovered => self.focus.question.requires_live_episode(),
                _ => true,
            }
    }
    /// Stable finite-stage identity can be checked before recovering original bodies or cost artifacts.
    pub fn key(&self, episode_id: &str) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.focus.stage_key(episode_id)
    }
    pub fn needs_work(&self) -> bool {
        matches!(
            self.state,
            SourceReadStageState::Pending | SourceReadStageState::Deferred { .. } | SourceReadStageState::Collecting
        )
    }
    /// An admitted owner remains owed without granting a replacement admission after a cold restore.
    pub fn needs_admission(&self) -> bool {
        matches!(self.state, SourceReadStageState::Pending | SourceReadStageState::Deferred { .. })
    }
    pub fn result(&self) -> Option<&DiagnosticCaptureRef> {
        match &self.state {
            SourceReadStageState::Captured { capture } => Some(capture),
            SourceReadStageState::Answered { answer } => Some(answer.result()),
            _ => None,
        }
    }
    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        self.is_valid()
            && self.basis_matches_episode(episode)
            && self.focus.target.telemetry_id().ok() == episode.scope.target.telemetry_id().ok()
            && (!matches!(self.state, SourceReadStageState::Recovered)
                || self.focus.question.requires_live_episode() && episode.lifecycle == DiagnosticLifecycle::Resolved)
            && match &self.focus.prerequisite {
                SourceReadPrerequisite::Mssql(proof) => proof.matches_episode(episode),
                SourceReadPrerequisite::Postgres(proof) => proof.matches_episode(episode),
                SourceReadPrerequisite::Mysql(proof) => proof.matches_episode(episode),
                SourceReadPrerequisite::ObservedReadableSecondaryReader { request } => {
                    matches!(
                        episode.signal,
                        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. }
                    ) && request.parent == episode.first
                        && request.is_readable_secondary_recovery_focus()
                        && episode.matches_recorded_request_origin(request)
                }
            }
    }
    fn basis_matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match &self.focus.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().map_or_else(
                || *self.focus.basis == episode.first,
                |continuation| {
                    *self.focus.basis == continuation.request.parent
                        && episode.matches_recorded_request_origin(&continuation.request)
                },
            ),
            SourceReadPrerequisite::Mssql(proof) => proof.basis_matches_episode(&self.focus.basis, episode),
            _ => *self.focus.basis == episode.first,
        }
    }
    pub fn transition(&self, state: SourceReadStageState) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if self.state == state {
            return Ok(self.clone());
        }
        let permitted = match self.state {
            SourceReadStageState::Pending => matches!(
                state,
                SourceReadStageState::Deferred { .. }
                    | SourceReadStageState::Collecting
                    | SourceReadStageState::Recovered
                    | SourceReadStageState::Stopped { .. }
            ),
            SourceReadStageState::Deferred { .. } => matches!(
                state,
                SourceReadStageState::Deferred { .. }
                    | SourceReadStageState::Collecting
                    | SourceReadStageState::Recovered
                    | SourceReadStageState::Stopped { .. }
            ),
            SourceReadStageState::Collecting => {
                matches!(
                    state,
                    SourceReadStageState::Captured { .. }
                        | SourceReadStageState::Answered { .. }
                        | SourceReadStageState::Stopped { .. }
                )
            }
            SourceReadStageState::Captured { .. }
            | SourceReadStageState::Answered { .. }
            | SourceReadStageState::Recovered
            | SourceReadStageState::Stopped { .. } => false,
        };
        let next = Self { focus: self.focus.clone(), state };
        if !permitted || !next.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(next)
    }
}
