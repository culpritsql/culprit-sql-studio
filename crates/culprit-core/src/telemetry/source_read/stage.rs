//! Bind each closed source question to its original evidence and diagnostic episode.
use super::mysql::MysqlPrerequisiteReceipts;
use super::{
    MAX_SOURCE_READ_STAGES, ObservationOrdinal, Result, SourceReadAnswer, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion, SourceReadStageState, SourceReadStages, invalid,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_protocol::{
    ActivityCondition, DiagnosticCaptureRef, DiagnosticLifecycle,
    source_read::{ReadAnswer, ReadFocus, ReadQuestion},
};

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

impl ReadAnswer for SourceReadAnswer {
    fn capture(&self) -> &DiagnosticCaptureRef {
        self.result()
    }
}

impl ReadFocus<SourceReadAnswer> for SourceReadFocus {
    type Question = SourceReadQuestion;
    type Episode = DiagnosticEpisode;
    const STAGE_LIMIT: usize = MAX_SOURCE_READ_STAGES;

    fn question(&self) -> Self::Question {
        self.question
    }

    fn position(&self) -> (usize, ObservationOrdinal) {
        (self.question.order(), self.observation_ordinal())
    }

    fn stage_key(&self, episode_id: &str) -> Result<String> {
        Self::stage_key(self, episode_id)
    }

    fn follows(&self, stages: &SourceReadStages) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => Self::follows_initial_metadata(proof, stages),
            _ => true,
        }
    }

    fn accepts(&self, state: &SourceReadStageState) -> bool {
        match state {
            SourceReadStageState::Answered { answer } => answer.matches_focus(self),
            _ if !self.is_valid() => false,
            SourceReadStageState::Captured { capture } => {
                !self.retains_result_rows()
                    && capture.is_valid()
                    && capture.capture != self.basis.capture
                    && capture.source_scope_id != self.basis.source_scope_id
            }
            SourceReadStageState::Recovered => self.question.requires_live_episode(),
            _ => true,
        }
    }

    fn matches_episode(&self, state: &SourceReadStageState, episode: &DiagnosticEpisode) -> bool {
        self.basis_matches_episode(episode)
            && self.target.same_resource(&episode.scope.target)
            && (!matches!(state, SourceReadStageState::Recovered) || episode.lifecycle == DiagnosticLifecycle::Resolved)
            && match &self.prerequisite {
                SourceReadPrerequisite::Mssql(proof) => episode.matches_mssql_prerequisite(proof),
                SourceReadPrerequisite::Postgres(proof) => episode.matches_postgres_prerequisite(proof),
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
}

impl SourceReadFocus {
    pub(super) fn qualifies_for_enrollment(&self, episode: &DiagnosticEpisode) -> bool {
        if episode.source_reads.get_focus(self).is_some() {
            // The episode has already verified this immutable receipt. A newer observation cannot replace it.
            return true;
        }
        self.matches_episode(&SourceReadStageState::Pending, episode)
            && match &self.prerequisite {
                SourceReadPrerequisite::Mssql(proof) if proof.requires_latest_original() => {
                    self.basis.as_ref() == &episode.latest
                }
                _ => true,
            }
    }

    fn basis_matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => proof.continuation().map_or_else(
                || *self.basis == episode.first,
                |continuation| {
                    *self.basis == continuation.request.parent
                        && episode.matches_recorded_request_origin(&continuation.request)
                },
            ),
            SourceReadPrerequisite::Mssql(proof) => {
                proof.matches_episode_basis(&self.basis, &episode.first)
                    && proof
                        .recorded_execution_request()
                        .is_none_or(|request| episode.matches_recorded_request_origin(request))
            }
            _ => *self.basis == episode.first,
        }
    }
}
