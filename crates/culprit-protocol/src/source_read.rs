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
mod policy;
mod receipt;
pub use policy::{QuestionDefinition, ReadPolicy, ReadSource, SnapshotQuestion, SnapshotRows};
pub use receipt::SnapshotReceipts;
mod scope;
pub use scope::{ReadAuthority, SharedReadAuthority, SourceReadExecutionScope};
mod stages;
pub use stages::SourceReadStages;

/// Maximum source-read stages enrolled on a single diagnostic episode, including continuations.
pub const MAX_SOURCE_READ_STAGES: usize = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationOrdinal {
    Initial,
    Continuation,
}

/// Recovery closes admission to new live work. A previously admitted read still owns its result.
pub trait ReadQuestion: Copy + Eq {
    type Dataset: Copy + PartialEq;
    type SharedAuthority: SharedReadAuthority;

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
    ) -> Result<SourceReadExecutionScope<Self::SharedAuthority>> {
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
        lifecycle != DiagnosticLifecycle::Resolved || !self.requires_live_episode()
    }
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
    pub state: SourceReadStageState<Answer>,
}

/// A refused question may be asked again while its incident goes on. A stopped one isn't.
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
    pub fn is_valid(&self) -> bool {
        self.state.accepts_focus(&self.focus)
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

    /// A refused question isn't asked again once its incident is over, so that this incident doesn't stay open for it.
    fn cannot_start(&self, lifecycle: DiagnosticLifecycle) -> bool {
        let was_asked = matches!(self.state, SourceReadStageState::Refused { .. });
        self.needs_admission()
            && (!self.focus.question().can_start_during(lifecycle)
                || was_asked && lifecycle == DiagnosticLifecycle::Resolved)
    }

    /// One that the server has refused keeps this as its reason.
    fn awaits_recovery(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.cannot_start(lifecycle) && !matches!(self.state, SourceReadStageState::Refused { .. })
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
