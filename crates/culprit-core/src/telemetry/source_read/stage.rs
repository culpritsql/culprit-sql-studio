//! Bind each closed source question to its original evidence and diagnostic episode.
use super::{
    MAX_SOURCE_READ_STAGES, ObservationOrdinal, Result, SourceReadAnswer, SourceReadFocus, SourceReadQuestion,
    SourceReadStage, SourceReadStages, invalid,
};
use crate::telemetry::{DiagnosticEpisode, SourceReadPrerequisite};
use culprit_model::{i18n::Message, message};
use culprit_protocol::{
    CollectionTarget, DiagnosticCaptureRef,
    own_followups::StartsFrom,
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
        self.is_valid() && self.prerequisite.matches_scope(scope)
    }
}

/// What an incident found out so far, the oldest answer first. The generated list hands each engine only its own.
pub(super) fn answered(stages: &SourceReadStages) -> Vec<(&SourceReadPrerequisite, &SourceReadAnswer)> {
    stages.answers().map(|(focus, answer)| (&focus.prerequisite, answer)).collect()
}

impl SourceReadFocus {
    /// Whether enough time has passed since the answer that this question continues, or that came too late.
    pub fn continuation_due(&self, episode: &DiagnosticEpisode, cooldown_seconds: u32) -> bool {
        self.has_its_turn(episode) && self.prerequisite.is_due(&answered(&episode.source_reads), cooldown_seconds)
    }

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
        match self.prerequisite.own().starts_from() {
            StartsFrom::Continuation => ObservationOrdinal::Continuation,
            StartsFrom::First | StartsFrom::Latest => ObservationOrdinal::Initial,
        }
    }

    fn stage_key(&self, episode_id: &str) -> Result<String> {
        Self::stage_key(self, episode_id)
    }

    fn follows(&self, stages: &SourceReadStages) -> bool {
        self.prerequisite.follows(&answered(stages))
    }

    fn accepts_answer(&self, answer: &SourceReadAnswer) -> bool {
        answer.matches_focus(self)
    }

    fn came_too_late(&self, answer: &SourceReadAnswer) -> bool {
        answer.own().came_too_late()
    }

    fn shares_answer(&self, asked: &Self, answer: &SourceReadAnswer) -> bool {
        let requests = self.prerequisite.stored_request().zip(asked.prerequisite.stored_request());
        self.question == asked.question
            && requests
                .zip(answer.own().response().saw_work_at)
                .is_some_and(|((request, asked), seen_at)| request.did_the_same(asked, seen_at))
    }

    fn requires_latest_original(&self) -> bool {
        self.prerequisite.own().starts_from() == StartsFrom::Latest
    }

    fn matches_prerequisite(&self, episode: &DiagnosticEpisode) -> bool {
        self.prerequisite.fits_incident(&self.basis, episode) && self.follows(&episode.source_reads)
    }
}
