//! Bind each closed source question to its original evidence and diagnostic episode.
use super::mysql::MysqlPrerequisiteReceipts;
use super::{
    MAX_SOURCE_READ_STAGES, ObservationOrdinal, Result, SourceReadAnswer, SourceReadFocus, SourceReadPrerequisite,
    SourceReadQuestion, SourceReadStage, SourceReadStages, invalid,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{DiagnosticEpisode, DiagnosticSignal};
use culprit_model::{i18n::Message, message};
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticCaptureRef,
    source_read::{ReadAnswer, ReadFocus, ReadQuestion, SelectedRead},
};

impl SourceReadFocus {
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

impl SelectedRead for SourceReadFocus {
    type Dataset = crate::telemetry::NativeDataset;
    type Question = SourceReadQuestion;
    type Scope = crate::facts::EngineFact;

    fn question(&self) -> Self::Question {
        self.question
    }

    fn basis(&self) -> &culprit_protocol::DiagnosticEvidenceRef {
        &self.basis
    }

    fn target(&self) -> &CollectionTarget {
        &self.target
    }

    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }

    fn selection_key(&self) -> Result<String> {
        self.key()
    }

    fn matches_activity_scope(&self, scope: &Self::Scope) -> bool {
        self.matches_mysql_activity_scope(scope)
    }
}

impl SourceReadFocus {
    /// It has an answer only while the trouble lasts, and nobody has asked it about this incident.
    pub(crate) fn cannot_wait(&self) -> bool {
        self.question.requires_live_episode() && self.observation_ordinal() == ObservationOrdinal::Initial
    }
}

/// Says which session an answer comes from, if another incident had asked for it.
pub(crate) fn shared_answer(stage: &SourceReadStage) -> Option<Message> {
    let request = stage.asked_as.as_ref()?.prerequisite.stored_request()?;
    Some(message!("view.incident_history.shared_answer", session = request.original.key.session.id.as_str()))
}

impl DiagnosticEpisode {
    /// It still owes a question that has an answer only while the trouble lasts.
    pub fn owes_live_question(&self) -> bool {
        self.source_read_admission_order().iter().any(|stage| stage.focus.cannot_wait())
    }
}

impl ReadAnswer for SourceReadAnswer {
    fn capture(&self) -> &DiagnosticCaptureRef {
        self.result()
    }
}

impl ReadFocus<SourceReadAnswer> for SourceReadFocus {
    type Episode = DiagnosticEpisode;
    const STAGE_LIMIT: usize = MAX_SOURCE_READ_STAGES;

    fn observation_ordinal(&self) -> ObservationOrdinal {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => proof.observation_ordinal(),
            _ => ObservationOrdinal::Initial,
        }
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

    fn accepts_answer(&self, answer: &SourceReadAnswer) -> bool {
        answer.matches_focus(self)
    }

    fn shares_answer(&self, asked: &Self, answer: &SourceReadAnswer) -> bool {
        let requests = self.prerequisite.stored_request().zip(asked.prerequisite.stored_request());
        self.question == asked.question
            && requests
                .zip(answer.response().saw_work_at)
                .is_some_and(|((request, asked), seen_at)| request.did_the_same(asked, seen_at))
    }

    fn requires_latest_original(&self) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(proof) if proof.requires_latest_original())
    }

    fn matches_prerequisite(&self, episode: &DiagnosticEpisode) -> bool {
        self.basis_matches_episode(episode)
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
    fn basis_matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        match &self.prerequisite {
            SourceReadPrerequisite::Postgres(proof) => {
                proof.matches_episode_basis(&self.basis, &episode.first, |request| {
                    episode.matches_recorded_request_origin(request)
                })
            }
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
