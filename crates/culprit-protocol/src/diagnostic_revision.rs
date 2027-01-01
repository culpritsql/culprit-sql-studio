//! Immutable diagnostic history. The episode owns native eligibility while this module
//! owns sequence, event installation, original receipts and the stable revision digest.
use crate::{DiagnosticAncestryReference, DiagnosticEvidenceRef, capture_id, invalid_page};
use culprit_model::{Result, UtcInstant, error_detail::DeliveryProblem};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod focused_result;
pub use focused_result::FocusResult;
mod kept_answers;
pub use kept_answers::{AnsweredPart, AnsweredSession, KeptAnswer, MAX_KEPT_ANSWERS, NewAnswer};
mod focus;
pub use focus::{FocusIntent, FocusPlan, FocusedCheckpoint};
mod baseline;
pub use baseline::{Absence, ObservationBatch};
mod receipts;
pub use receipts::{DiagnosticReferences, RevisionEvidence};
mod number;
pub use number::EpisodeRevision;
mod investigations;
pub use investigations::{
    DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome, QuestionStage, population_stage_key,
    primary_investigation_progress, question_stage_key, record_investigation_attempt,
};
mod incident;
pub use incident::{AfterRestart, IncidentRecovery, NativeIncident, OldMoment, TroubleOf};
mod original;
pub use original::{OriginalAcquisition, RecoveryInventory};
mod report;
pub use report::{DiagnosticReport, NativeAnswer};
mod groups;
pub use groups::{Comparison, GroupExtent, GroupReport, OriginalGroups, OriginalSpan, OriginalState};
mod hidden_run;
pub use hidden_run::{HiddenRun, RunGap};
mod history;
pub use history::{
    EpisodeHistory, HistoryOf, RecoveryBasis, ReportOrigin, RevisionReport, RevisionSignal, TransitionViolation,
    episode_id,
};
mod moments;
pub use culprit_model::moment::MomentTime;
pub use moments::{CountedAround, EarlierMoments, Moment, Moments};
mod not_followed;
pub use not_followed::{EarlierIncident, HOURS_TO_NAME_THE_EARLIER, NotFollowed};
mod often;
pub use often::{Often, Seldom};
mod published;
pub use published::{
    InputPositions, PublishedAdmission, PublishedEpisode, PublishedExecution, PublishedInvestigation, PublishedLineage,
    PublishedQuestion, PublishedQuestionState, PublishedRevision, ReusedContext, WithheldPart,
};
mod recorded;
pub use recorded::Recorded;
mod runs;
pub use runs::{FailedWork, GoodRun, WorkRow};
mod told;
pub use told::Told;
mod unseen_end;
pub use unseen_end::{Miss, ReadLacks, UnseenEnd};
mod recurrence;
pub(crate) use recurrence::are_valid;
pub use recurrence::{
    EndedStatement, HOURS_TO_COME_BACK, MAX_ENDED_STATEMENTS, Recurrence, StatementPause, StatementRecurrence,
};

pub struct DiagnosticCommit<Episode, Intent, Focuses = ()> {
    /// In the order of [`DiagnosticUpdate`](crate::collector_diagnostics::DiagnosticUpdate).
    pub revisions: Vec<DiagnosticRevision<Episode, Intent>>,
    pub checkpoint: crate::DiagnosticCheckpoint<Episode>,
    /// What the input didn't change, and why.
    pub refusals: Vec<crate::DiagnosisRefusal>,
    pub focuses: Focuses,
    /// What the poll saw below the limits of an incident. It explains the hour later, and isn't a part of the step.
    pub short_waits: Vec<crate::blocking::ShortWait>,
}

impl<Episode, Intent, Focuses> DiagnosticCommit<Episode, Intent, Focuses> {
    /// Planning state is transient. Only authenticated revisions and the checkpoint go into the journal.
    pub fn into_commit(self) -> DiagnosticCommit<Episode, Intent> {
        self.with(())
    }

    fn with<Other>(self, focuses: Other) -> DiagnosticCommit<Episode, Intent, Other> {
        let Self { revisions, checkpoint, refusals, short_waits, .. } = self;
        DiagnosticCommit { revisions, checkpoint, refusals, focuses, short_waits }
    }
}

impl<Episode: crate::CheckpointEpisode, Intent> DiagnosticCommit<Episode, Intent> {
    pub fn with_focuses<Focus>(
        self,
        focuses: Vec<(String, Focus)>,
    ) -> DiagnosticCommit<Episode, Intent, Vec<(String, Focus)>> {
        self.with(focuses)
    }

    /// Seal a checkpoint only after validating all retained episode owners and original receipts together.
    pub fn publish(
        target: &crate::CollectionTarget,
        input: &crate::DiagnosticCaptureRef,
        watches: crate::blocking::PollWatches,
        ended: Vec<EndedStatement>,
        recorded: Vec<Recorded>,
        mut episodes: Vec<Episode>,
        revisions: Vec<DiagnosticRevision<Episode, Intent>>,
    ) -> Result<Self>
    where
        Episode: RevisionEpisode,
    {
        while episodes.len() > crate::MAX_DIAGNOSTIC_EPISODES {
            if !crate::collector_diagnostics::forget_oldest(&mut episodes) {
                return Err(culprit_model::locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.count"));
            }
        }
        let checkpoint = crate::DiagnosticCheckpoint {
            controller_version: Episode::CONTROLLER_VERSION,
            target: target.clone(),
            input: input.clone(),
            watches,
            ended,
            recorded,
            episodes,
        };
        if !checkpoint.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Self { revisions, checkpoint, refusals: Vec::new(), focuses: (), short_waits: Vec::new() })
    }
}

pub trait RevisionEpisode: crate::CheckpointEpisode + PartialEq + Serialize + Sized {
    type Intent: FocusIntent<Episode = Self>;
    const MAX_INPUTS: usize;

    fn is_valid(&self) -> bool;
    type Source: crate::diagnostic_scope::DiagnosticSource;
    type Signal: RevisionSignal;
    type Report: RevisionReport<Self::Signal>;
    type Focus: crate::source_read::ReadFocus<Self::Answer, Episode = Self>;
    type Answer: crate::source_read::ReadAnswer + PartialEq;

    fn from_history(history: HistoryOf<Self>) -> Result<Self>;
    fn history(&self) -> &HistoryOf<Self>;
    fn history_mut(&mut self) -> &mut HistoryOf<Self>;
    fn accepts_read_transition(&self, next: &Self) -> bool;
    fn has_reusable_context(&self, focus: &Self::Focus) -> bool;

    fn settle_recovery(mut self) -> Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.history_mut().recover_pending_reads()?;
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(self)
    }

    fn read_stages(&self) -> &crate::source_read::SourceReadStages<Self::Focus, Self::Answer> {
        &self.history().source_reads
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticRevision<Episode, Intent> {
    pub id: String,
    pub controller_version: u32,
    pub episode: Episode,
    pub previous_revision: Option<EpisodeRevision>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    pub analyzed_at: UtcInstant,
    /// Present only when this transition installs a new immutable investigation event.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub investigation: Option<Box<DiagnosticInvestigationEvent<Intent>>>,
}

impl<Episode: RevisionEpisode<Intent = Intent>, Intent: FocusIntent<Episode = Episode>>
    DiagnosticRevision<Episode, Intent>
{
    pub fn is_valid(&self) -> bool {
        self.referenced_evidence().is_ok()
    }

    fn event_is_consistent(&self) -> bool {
        match self.investigation.as_deref() {
            Some(event) => {
                event.recorded_on(&self.episode)
                    && event.key().is_ok_and(|key| self.episode.history().investigation_event.as_ref() == Some(&key))
            }
            None => self.previous_revision.is_some() || self.episode.history().investigation_event.is_none(),
        }
    }

    /// The caller still authenticates the manifest and original rows. This walk checks that
    /// each named position and capture has a single meaning across every saved role.
    pub fn referenced_evidence(&self) -> Result<Vec<DiagnosticAncestryReference<'_>>> {
        if self.controller_version == 0
            || self.inputs.len() > Episode::MAX_INPUTS
            || self.previous_revision != self.episode.history().revision.previous()
            || !self.episode.history().told.is_valid(self.episode.history().revision)
            || !self.episode.is_valid()
            || !self.event_is_consistent()
            || !self.expected_id().is_ok_and(|expected| expected == self.id)
        {
            return Err(DeliveryProblem::Integrity.error());
        }
        let mut walk = RevisionEvidence::from_inputs(&self.inputs)?;
        walk.visit_episode(&self.episode, self.investigation.as_deref())?;
        walk.verified_links()
    }

    pub fn expected_id(&self) -> Result<String> {
        capture_id(&(
            "diagnostic-revision-v1",
            self.controller_version,
            &self.episode,
            &self.previous_revision,
            &self.inputs,
            &self.investigation,
        ))
    }

    /// A native state transition cannot replace the compact owner-event reference.
    pub fn between(before: Option<&Episode>, next: Episode, at: &str) -> Result<Option<Self>> {
        Self::with_inputs(before, next, at, &[])
    }

    /// Admit supplemental original receipts before sealing the revision. Repeated references
    /// retain their first position, while conflicts at a single position are rejected.
    pub fn with_inputs(
        before: Option<&Episode>,
        next: Episode,
        at: &str,
        focused_inputs: &[&DiagnosticEvidenceRef],
    ) -> Result<Option<Self>> {
        if before.and_then(|episode| episode.history().investigation_event.as_ref())
            != next.history().investigation_event.as_ref()
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Self::transition(before, next, None, at, focused_inputs)
    }

    /// A different attempt remains history even if the native symptom and analysis status did not change.
    pub fn with_investigation(
        before: &Episode,
        mut next: Episode,
        event: DiagnosticInvestigationEvent<Intent>,
        at: &str,
    ) -> Result<Option<Self>> {
        if !event.matches_episode(before) || !event.recorded_on(&next) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let key = event.key()?;
        let changed = before.history().investigation_event.as_ref() != Some(&key);
        next.history_mut().investigation_event = Some(key);
        Self::transition(Some(before), next, changed.then(|| Box::new(event)), at, &[])
    }

    fn transition(
        before: Option<&Episode>,
        mut next: Episode,
        investigation: Option<Box<DiagnosticInvestigationEvent<Intent>>>,
        at: &str,
        focused_inputs: &[&DiagnosticEvidenceRef],
    ) -> Result<Option<Self>> {
        let analyzed_at = UtcInstant::parse(at).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        if let Some(before) = before {
            if !before.is_valid() {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
            if before == &next {
                return Ok(None);
            }
            if !next.history_mut().come_after(before.history(), investigation.as_deref()) {
                return Err(culprit_model::locate_error!(invalid_page()));
            }
        }
        let mut walk = RevisionEvidence::default();
        walk.visit_episode(&next, investigation.as_deref())
            .map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        // Supplemental parent and shared-owner receipts follow the episode inputs in the
        // existing digest order. Admit them before signing, under the same uniqueness and count limits.
        for reference in focused_inputs {
            walk.input(crate::DiagnosticAncestryRole::Investigation, reference)
                .map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        }
        let inputs = walk.into_inputs(Episode::MAX_INPUTS)?;
        let mut revision = Self {
            id: String::new(),
            controller_version: Episode::CONTROLLER_VERSION,
            episode: next,
            previous_revision: before.map(|episode| episode.history().revision),
            inputs,
            analyzed_at,
            investigation,
        };
        revision.check_predecessor(before).map_err(|_| culprit_model::locate_error!(invalid_page()))?;
        revision.id = revision.expected_id()?;
        if !revision.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(Some(revision))
    }
}
