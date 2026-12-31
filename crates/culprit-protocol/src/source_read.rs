//! A recorded read advances from admission to a single immutable outcome.
//! The diagnostic owner binds a question, its answer and the episode that admitted it.
use crate::{
    DiagnosticCaptureRef, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::RevisionEpisode, invalid_page,
};
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod progress;
pub use progress::{EpisodeQuestion, FollowupOrigin, ReadProgress};
mod hidden_start;
mod policy;
mod receipt;
pub use hidden_start::WithoutStart;
pub use policy::{QuestionDefinition, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotRows};
pub use receipt::SnapshotReceipts;
mod scope;
pub use scope::{ReadAuthority, SourceReadExecutionScope};
mod stages;
pub use stages::SourceReadStages;
#[cfg(test)]
pub(crate) mod tests;

/// Maximum source-read stages enrolled on a single diagnostic episode, including continuations.
pub const MAX_SOURCE_READ_STAGES: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationOrdinal {
    Initial,
    Continuation,
}

/// Recovery closes admission to new live work. A previously admitted read still owns its result.
pub trait ReadQuestion: Copy + Eq {
    type Dataset: Copy + PartialEq;

    fn admission_owner(&self) -> Option<culprit_model::EngineId>;
    fn contract(self) -> QuestionDefinition<Self::Dataset>;
    fn admit_before(self) -> Option<Self>;

    fn accepts_dataset(self, dataset: Self::Dataset) -> bool {
        self.contract().dataset() == Some(dataset)
    }

    fn policy(self) -> ReadPolicy {
        self.contract().policy()
    }

    /// Activity has no dataset. It cannot stand in for a requested snapshot, or vice versa.
    fn execution_for<'a>(
        self,
        dataset: Option<Self::Dataset>,
        sources: impl Iterator<Item = &'a str>,
        context: &crate::NativeReadContext,
    ) -> Result<SourceReadExecutionScope> {
        let owner = SourceReadExecutionScope::from_context(self, context)?;
        let contract = self.contract();
        if contract.dataset() != dataset || !contract.policy().source.accepts(sources) {
            return Err(invalid_page());
        }
        Ok(owner)
    }

    fn requires_live_episode(self) -> bool {
        self.policy().needs_live_episode
    }

    fn accepts_engine(self, engine: &culprit_model::EngineId) -> bool {
        self.admission_owner().is_none_or(|owner| owner == *engine)
    }

    fn can_start_during(self, lifecycle: DiagnosticLifecycle) -> bool {
        match lifecycle {
            DiagnosticLifecycle::Active | DiagnosticLifecycle::Uncertain => true,
            DiagnosticLifecycle::Resolved | DiagnosticLifecycle::Happened => !self.requires_live_episode(),
            DiagnosticLifecycle::NoLongerObserved | DiagnosticLifecycle::NotFollowed => false,
        }
    }
}

/// Which work an answer is about.
pub trait SeenWork {
    /// When it saw at work what the asked request runs. None if that had ended, or if the answer is about this request
    /// alone.
    fn saw_work_at(&self) -> Option<&str>;
}

/// Each of these answers is about one session, one recorded query or one moment of the server. No other request can use
/// them.
#[macro_export]
macro_rules! about_one_request {
    ($($answer:ty),+ $(,)?) => {
        $( impl $crate::source_read::SeenWork for $answer {
            fn saw_work_at(&self) -> Option<&str> {
                None
            }
        } )+
    };
}

/// Bind an observed source question to the authority that can execute it.
pub trait SelectedRead {
    type Dataset;
    type Question: ReadQuestion<Dataset = crate::DatasetFields<Self::Dataset>>;
    type Scope;
    fn question(&self) -> Self::Question;
    fn basis(&self) -> &crate::DiagnosticEvidenceRef;
    fn target(&self) -> &crate::CollectionTarget;
    fn is_valid(&self) -> bool;

    fn validated_target(&self) -> Option<&crate::CollectionTarget> {
        self.is_valid().then(|| self.target())
    }
    fn selection_key(&self) -> culprit_model::Result<String>;
    fn matches_activity_scope(&self, scope: &Self::Scope) -> bool;
}

/// A question that can be about one request.
pub trait AsksAboutRequest<Row> {
    /// The request that its proof kept. `None` if it kept none, or if the question doesn't hold together.
    fn asked_request(&self) -> Option<&crate::activity::ActivityRequestFocus<Row>>;
}

/// Native proof required to attach an observation to its owner.
pub trait ReadFocus<Answer>:
    SelectedRead + Clone + PartialEq + crate::diagnostic_revision::DiagnosticReferences
{
    type Episode: RevisionEpisode<Focus = Self, Answer = Answer>;
    const STAGE_LIMIT: usize;

    fn observation_ordinal(&self) -> ObservationOrdinal;
    fn position(&self) -> (usize, ObservationOrdinal) {
        (self.question().policy().order, self.observation_ordinal())
    }
    fn stage_key(&self, episode_id: &str) -> Result<String>;
    fn follows(&self, stages: &SourceReadStages<Self, Answer>) -> bool;
    fn accepts_answer(&self, answer: &Answer) -> bool;
    /// Whether the request that it's about had ended before the server was asked, so that the answer says nothing.
    fn came_too_late(&self, answer: &Answer) -> bool;
    /// Whether this question needs no read of its own, because another incident asked the same about the same work.
    fn shares_answer(&self, asked: &Self, answer: &Answer) -> bool;
    fn matches_prerequisite(&self, episode: &Self::Episode) -> bool;
    fn requires_latest_original(&self) -> bool;
}

pub trait ReadAnswer: crate::diagnostic_revision::DiagnosticReferences {
    fn capture(&self) -> &DiagnosticCaptureRef;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SourceReadStage<Focus, Answer> {
    pub focus: Focus,
    /// The question of another incident that the answer belongs to. None if this incident asked itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub asked_as: Option<Box<Focus>>,
    pub state: SourceReadStageState<Answer>,
    /// Why its last try had no answer, while it is asked again. An answer that didn't count stays here until the question is
    /// over, because such answers are counted, and the next one is worth something only after another look at the trouble.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_try: Option<DiagnosticAnalysisIssue>,
}

/// A refused question may be asked again while its incident goes on, and one whose try broke a rule also later. A stopped
/// one isn't.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceReadStageState<Answer> {
    Pending,
    Deferred { issue: DiagnosticAnalysisIssue },
    Collecting,
    Answered { answer: Box<Answer> },
    Recovered,
    Stopped { issue: DiagnosticAnalysisIssue },
    Refused { issue: DiagnosticAnalysisIssue },
}

impl<Answer> SourceReadStageState<Answer> {
    /// An answered question owns its full proof. A stored result without an answer never settles a question.
    fn accepts_focus(&self, focus: &impl ReadFocus<Answer>) -> bool {
        match self {
            Self::Answered { answer } => focus.accepts_answer(answer),
            _ if !focus.is_valid() => false,
            Self::Recovered => focus.question().requires_live_episode(),
            _ => true,
        }
    }
}

fn belongs_to_episode<Focus: ReadFocus<Answer>, Answer>(focus: &Focus, episode: &Focus::Episode) -> bool {
    focus.target().same_resource(&episode.history().scope.target) && focus.matches_prerequisite(episode)
}

impl<Answer> SourceReadStageState<Answer> {
    pub fn lacks_permission(&self) -> bool {
        self.issue().is_some_and(DiagnosticAnalysisIssue::lacks_permission)
    }

    /// Why the question has no answer.
    pub fn issue(&self) -> Option<&DiagnosticAnalysisIssue> {
        match self {
            Self::Deferred { issue } | Self::Stopped { issue } | Self::Refused { issue } => Some(issue),
            _ => None,
        }
    }
}

impl<Answer: PartialEq> SourceReadStageState<Answer> {
    fn permits(&self, next: &Self) -> bool {
        self == next
            || match self {
                Self::Pending | Self::Deferred { .. } | Self::Refused { .. } => matches!(
                    next,
                    Self::Deferred { .. }
                        | Self::Collecting
                        | Self::Recovered
                        | Self::Stopped { .. }
                        | Self::Refused { .. }
                ),
                Self::Collecting => {
                    matches!(next, Self::Answered { .. } | Self::Stopped { .. } | Self::Refused { .. })
                }
                Self::Answered { .. } | Self::Recovered | Self::Stopped { .. } => false,
            }
    }
}

impl<Focus: ReadFocus<Answer>, Answer> SourceReadStage<Focus, Answer> {
    pub fn new(focus: Focus, state: SourceReadStageState<Answer>) -> Self {
        Self { focus, asked_as: None, state, last_try: None }
    }

    /// Why it has no answer, or none so far.
    pub fn reason(&self) -> Option<&DiagnosticAnalysisIssue> {
        self.state.issue().or(self.last_try.as_ref())
    }

    /// Its last answer that didn't count, because nobody knows whether it is from the run of the trouble. Whatever has kept
    /// the question waiting since then doesn't change that.
    pub fn unproven_try(&self) -> Option<&DiagnosticAnalysisIssue> {
        let known = [self.state.issue(), self.last_try.as_ref()];
        known.into_iter().flatten().find(|issue| issue.waits_for_a_look_after().is_some())
    }

    /// Why it had no answer so far, once it is in this state.
    fn last_try_in(&self, state: &SourceReadStageState<Answer>) -> Option<DiagnosticAnalysisIssue> {
        let unproven = self.unproven_try().cloned();
        match state {
            SourceReadStageState::Collecting => {
                unproven.or_else(|| DiagnosticAnalysisIssue::while_asked(self.reason()))
            }
            SourceReadStageState::Deferred { issue } | SourceReadStageState::Refused { issue } => {
                unproven.filter(|_| issue.waits_for_a_look_after().is_none())
            }
            _ => None,
        }
    }

    fn accepts_last_try(&self) -> bool {
        self.last_try.as_ref().is_none_or(|last| match &self.state {
            SourceReadStageState::Collecting => true,
            SourceReadStageState::Deferred { issue } | SourceReadStageState::Refused { issue } => {
                last.waits_for_a_look_after().is_some() && issue.waits_for_a_look_after().is_none()
            }
            _ => false,
        })
    }

    fn enter(&mut self, state: SourceReadStageState<Answer>) {
        self.last_try = self.last_try_in(&state);
        self.state = state;
    }

    /// Whether a reader learns nothing from the next state of this question. A new field has to be decided here.
    fn says_the_same(&self, next: &Self) -> bool
    where
        Answer: PartialEq,
    {
        // The reason has it.
        let Self { focus, asked_as, state, last_try: _ } = self;
        (focus, asked_as) == (&next.focus, &next.asked_as)
            && if self.needs_work() && next.needs_work() {
                DiagnosticAnalysisIssue::leave_the_same_open(self.reason(), next.reason())
            } else {
                *state == next.state
            }
    }

    pub fn is_valid(&self) -> bool {
        if !self.accepts_last_try() {
            return false;
        }
        let Some(asked) = &self.asked_as else { return self.state.accepts_focus(&self.focus) };
        let SourceReadStageState::Answered { answer } = &self.state else { return false };
        self.focus.is_valid() && asked.accepts_answer(answer) && self.focus.shares_answer(asked, answer)
    }

    /// Its answer says nothing, because the request that it's about had ended before.
    pub fn came_too_late(&self) -> bool {
        matches!(&self.state, SourceReadStageState::Answered { answer } if self.focus.came_too_late(answer))
    }

    /// The question that was really asked, with its answer.
    pub fn answered(&self) -> Option<(&Focus, &Answer)> {
        match &self.state {
            SourceReadStageState::Answered { answer } => {
                Some((self.asked_as.as_deref().unwrap_or(&self.focus), answer.as_ref()))
            }
            _ => None,
        }
    }

    pub fn matches_episode(&self, episode: &Focus::Episode) -> bool {
        self.is_valid()
            && belongs_to_episode(&self.focus, episode)
            && (!matches!(self.state, SourceReadStageState::Recovered)
                || episode.history().lifecycle == DiagnosticLifecycle::Resolved)
    }

    /// Check the stable identity before recovering original bodies or cost artifacts.
    pub fn key(&self, episode_id: &str) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.focus.stage_key(episode_id)
    }

    pub fn needs_work(&self) -> bool {
        self.needs_admission() || matches!(self.state, SourceReadStageState::Collecting)
    }

    /// An admitted owner remains owed without granting a replacement admission after a cold restore.
    pub fn needs_admission(&self) -> bool {
        matches!(
            self.state,
            SourceReadStageState::Pending
                | SourceReadStageState::Deferred { .. }
                | SourceReadStageState::Refused { .. }
        )
    }

    /// Whether its last try had a reason to which nobody knows an end: the server refused it, or was too busy.
    fn waits_for_the_server(&self) -> bool {
        matches!(&self.state, SourceReadStageState::Refused { issue } if !issue.outlives_its_incident())
    }

    /// Such a question isn't asked again once its incident is over, so that this incident doesn't stay open for it.
    fn cannot_start(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.needs_admission()
            && (!self.focus.question().can_start_during(lifecycle)
                || self.waits_for_the_server() && lifecycle == DiagnosticLifecycle::Resolved)
    }

    /// One that had no answer because of the server keeps this as its reason.
    fn awaits_recovery(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.cannot_start(lifecycle) && !self.waits_for_the_server()
    }

    pub fn owes_work(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.needs_work() && !self.cannot_start(lifecycle)
    }

    /// A captured answer can materialize native facts, but must keep the original attempt's receipt.
    pub fn records_outcome(&self, outcome: &crate::diagnostic_revision::DiagnosticInvestigationOutcome) -> bool
    where
        Answer: ReadAnswer,
    {
        use crate::diagnostic_revision::DiagnosticInvestigationOutcome as Outcome;
        match outcome {
            Outcome::Captured { capture, .. } => self.result() == Some(capture),
            Outcome::Admitted => matches!(self.state, SourceReadStageState::Collecting),
            Outcome::Stopped { issue } => {
                matches!(&self.state,SourceReadStageState::Stopped{issue:actual} if issue==actual)
            }
            Outcome::Refused { issue } => {
                matches!(&self.state, SourceReadStageState::Refused { issue: actual } if issue == actual)
            }
        }
    }

    pub fn result(&self) -> Option<&DiagnosticCaptureRef>
    where
        Answer: ReadAnswer,
    {
        match &self.state {
            SourceReadStageState::Answered { answer } => Some(answer.capture()),
            _ => None,
        }
    }

    fn permits(&self, state: &SourceReadStageState<Answer>, lifecycle: DiagnosticLifecycle) -> bool
    where
        Answer: PartialEq,
    {
        self.state.permits(state)
            && match state {
                SourceReadStageState::Collecting => !self.cannot_start(lifecycle),
                SourceReadStageState::Recovered => !self.focus.question().can_start_during(lifecycle),
                _ => true,
            }
    }

    /// This question with the answer that another incident got, if it is still open and the answer is about the same work.
    fn answered_by(&self, others: &SourceReadStages<Focus, Answer>, lifecycle: DiagnosticLifecycle) -> Option<Self>
    where
        Answer: Clone,
    {
        if !self.owes_work(lifecycle) || !self.needs_admission() {
            return None;
        }
        let own = others.iter().filter(|stage| stage.asked_as.is_none());
        let (asked, answer) =
            own.filter_map(Self::answered).find(|(asked, answer)| self.focus.shares_answer(asked, answer))?;
        let state = SourceReadStageState::Answered { answer: Box::new(answer.clone()) };
        Some(Self { focus: self.focus.clone(), asked_as: Some(Box::new(asked.clone())), state, last_try: None })
    }

    /// Whether the next revision of an incident may have this question in its new state.
    fn accepts_next(&self, next: &Self, lifecycle: DiagnosticLifecycle) -> bool
    where
        Answer: PartialEq,
    {
        if self.asked_as == next.asked_as {
            return self.permits(&next.state, lifecycle) && next.last_try == self.last_try_in(&next.state);
        }
        self.asked_as.is_none() && next.is_valid() && self.needs_admission() && self.owes_work(lifecycle)
    }

    fn check_transition(&self, state: &SourceReadStageState<Answer>, lifecycle: DiagnosticLifecycle) -> Result<()>
    where
        Answer: PartialEq,
    {
        if !self.is_valid()
            || !self.permits(state, lifecycle)
            || self.state != *state && !state.accepts_focus(&self.focus)
        {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }
}
