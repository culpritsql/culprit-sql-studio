//! A recorded read advances from admission to a single immutable outcome.
//! The diagnostic owner binds a question, its answer and the episode that admitted it.
use crate::{DiagnosticCaptureRef, DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue, invalid_page};
use culprit_model::Result;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod progress;
pub use progress::{EpisodeQuestion, ReadProgress, StoredReport};
mod policy;
mod receipt;
pub use policy::{QuestionDefinition, ReadPolicy, SnapshotQuestion, SnapshotRows};
pub use receipt::SnapshotReceipts;
mod scope;
pub use scope::{ReadAuthority, SharedReadAuthority, SourceReadExecutionScope};
mod stages;
pub use stages::SourceReadStages;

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
        if contract.dataset() != dataset || !contract.policy().accepts_sources(sources) {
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

/// Native proof required to attach an observation to its owner.
pub trait ReadFocus<Answer>: Clone + PartialEq {
    type Question: ReadQuestion;
    type Episode;
    const STAGE_LIMIT: usize;

    fn question(&self) -> Self::Question;
    fn observation_ordinal(&self) -> ObservationOrdinal;
    fn position(&self) -> (usize, ObservationOrdinal) {
        (self.question().policy().order, self.observation_ordinal())
    }
    fn stage_key(&self, episode_id: &str) -> Result<String>;
    fn follows(&self, stages: &SourceReadStages<Self, Answer>) -> bool;
    fn accepts(&self, state: &SourceReadStageState<Answer>) -> bool;
    fn matches_episode(&self, state: &SourceReadStageState<Answer>, episode: &Self::Episode) -> bool;
}

pub trait ReadAnswer {
    fn capture(&self) -> &DiagnosticCaptureRef;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SourceReadStage<Focus, Answer> {
    pub focus: Focus,
    pub state: SourceReadStageState<Answer>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceReadStageState<Answer> {
    Pending,
    Deferred { issue: DiagnosticAnalysisIssue },
    Collecting,
    Captured { capture: DiagnosticCaptureRef },
    Answered { answer: Box<Answer> },
    Recovered,
    Stopped { issue: DiagnosticAnalysisIssue },
}

impl<Answer: PartialEq> SourceReadStageState<Answer> {
    fn permits(&self, next: &Self) -> bool {
        self == next
            || match self {
                Self::Pending | Self::Deferred { .. } => {
                    matches!(next, Self::Deferred { .. } | Self::Collecting | Self::Recovered | Self::Stopped { .. })
                }
                Self::Collecting => {
                    matches!(next, Self::Captured { .. } | Self::Answered { .. } | Self::Stopped { .. })
                }
                Self::Captured { .. } | Self::Answered { .. } | Self::Recovered | Self::Stopped { .. } => false,
            }
    }
}

impl<Focus: ReadFocus<Answer>, Answer> SourceReadStage<Focus, Answer> {
    pub fn is_valid(&self) -> bool {
        self.focus.accepts(&self.state)
    }

    pub fn matches_episode(&self, episode: &Focus::Episode) -> bool {
        self.is_valid() && self.focus.matches_episode(&self.state, episode)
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
        matches!(self.state, SourceReadStageState::Pending | SourceReadStageState::Deferred { .. })
    }

    fn awaits_recovery(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.needs_admission() && !self.focus.question().can_start_during(lifecycle)
    }

    pub fn owes_work(&self, lifecycle: DiagnosticLifecycle) -> bool {
        self.needs_work() && !self.awaits_recovery(lifecycle)
    }

    pub fn result(&self) -> Option<&DiagnosticCaptureRef>
    where
        Answer: ReadAnswer,
    {
        match &self.state {
            SourceReadStageState::Captured { capture } => Some(capture),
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
                SourceReadStageState::Collecting => !self.awaits_recovery(lifecycle),
                SourceReadStageState::Recovered => !self.focus.question().can_start_during(lifecycle),
                _ => true,
            }
    }

    fn check_transition(&self, state: &SourceReadStageState<Answer>, lifecycle: DiagnosticLifecycle) -> Result<()>
    where
        Answer: PartialEq,
    {
        if !self.is_valid() || !self.permits(state, lifecycle) || self.state != *state && !self.focus.accepts(state) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Ok(())
    }
}
