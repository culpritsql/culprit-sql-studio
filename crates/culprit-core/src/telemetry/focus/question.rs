//! Implemented questions retain an exact original receipt; only request questions carry an Activity participant.
use crate::facts::EngineFact;
use crate::telemetry::NativeDataset;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::SnapshotInput;
#[cfg(test)]
export_bindings!(DiagnosticFocus, EngineFocus,);

use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionTarget, Deserialize,
    DiagnosticEvidenceRef, RecordedExecutionFocus, Serialize, TS,
};
use crate::telemetry::{
    CollectionSelection, DiagnosticEpisode, EngineDiagnosis, FocusedRecipeKind, RecipeSelector, SnapshotDataset,
    SnapshotSelectionFocus, SourceReadFocus, TelemetryRecord,
};
use culprit_model::{ActivityKey, Result, i18n::Message};
use culprit_protocol::activity::AskedChain;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum DiagnosticFocus {
    RecordedExecution {
        focus: Box<RecordedExecutionFocus>,
    },
    SourceRead {
        focus: Box<SourceReadFocus>,
    },
    Blocking {
        focus: Box<ActivityRequestFocus>,
        /// The others of the chain, whose statements a server can name after they ended.
        #[serde(default, skip_serializing_if = "AskedChain::is_empty")]
        #[ts(as = "Option<AskedChain>", optional)]
        chain: AskedChain,
    },
    CurrentRequestWork {
        focus: Box<ActivityRequestFocus>,
    },
    #[serde(untagged)]
    Engine(EngineFocus),
}

culprit_knowledge_roster::engine_focuses! {
    /// A question that only its own engine asks. Its fields already say which one it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    pub enum EngineFocus about ActivityObservation, asked by DiagnosticEpisode,
    selected from NativeDataset with FocusedRecipeKind as CollectionSelection, answered by EngineFact,
    read from CollectionDescription, found as EngineDiagnosis
}

/// What a question starts from: a recorded execution, a saved source, or a request that was seen running.
enum Origin<'a> {
    Execution(&'a RecordedExecutionFocus),
    Source(&'a SourceReadFocus),
    Request(&'a ActivityRequestFocus),
}

impl DiagnosticFocus {
    pub fn own(question: impl Into<EngineFocus>) -> Self {
        Self::Engine(question.into())
    }

    /// `None` for a question that every engine can ask.
    pub(super) fn of_its_engine(&self) -> Option<&EngineFocus> {
        match self {
            Self::Engine(question) => Some(question),
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
        }
    }

    fn origin(&self) -> Origin<'_> {
        match self {
            Self::RecordedExecution { focus } => Origin::Execution(focus),
            Self::SourceRead { focus } => Origin::Source(focus),
            Self::Blocking { focus, .. } | Self::CurrentRequestWork { focus } => Origin::Request(focus),
            Self::Engine(question) => Origin::Request(question.participant()),
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        self.of_its_engine().map(EngineFocus::owner)
    }

    /// The request that the question is about, as a poll saw it.
    pub fn request(&self) -> Option<&ActivityRequestFocus> {
        match self.origin() {
            Origin::Execution(_) => None,
            Origin::Source(focus) => focus.prerequisite.stored_request(),
            Origin::Request(focus) => Some(focus),
        }
    }
    /// The first question of its kind about something that can be over at any moment. A question about recorded work, or
    /// a further one about something that is already known, can wait its turn.
    pub fn cannot_wait(&self, episode: &DiagnosticEpisode) -> bool {
        match self.origin() {
            Origin::Execution(_) => false,
            Origin::Source(focus) => focus.cannot_wait(),
            Origin::Request(_) if matches!(episode.signal, crate::telemetry::DiagnosticSignal::LockWait { .. }) => {
                episode.needs_blocking_statements()
            }
            Origin::Request(_) => !episode.has_answer(),
        }
    }
    pub fn activity_participant(&self) -> Option<&ActivityRequestFocus> {
        match self.origin() {
            Origin::Execution(_) | Origin::Source(_) => None,
            Origin::Request(focus) => Some(focus),
        }
    }
    pub fn activity_participant_mut(&mut self) -> Option<&mut ActivityRequestFocus> {
        match self {
            Self::RecordedExecution { .. } | Self::SourceRead { .. } => None,
            Self::Blocking { focus, .. } | Self::CurrentRequestWork { focus } => Some(focus),
            Self::Engine(question) => Some(question.participant_mut()),
        }
    }
    /// The request that justifies a question about every request of its poll.
    pub fn population_participant(&self) -> Option<&ActivityRequestFocus> {
        let question = self.of_its_engine()?;
        question.whole_poll().map(|_| question.participant())
    }
    /// Whether its read looks at this request, too.
    pub(in crate::telemetry) fn asks_about(&self, request: &ActivityKey) -> bool {
        self.of_its_engine().is_some_and(|question| question.asks_about(request))
    }
    pub(super) fn with_participants(self, others: AskedChain) -> Option<Self> {
        match self {
            Self::Blocking { focus, .. } => Some(Self::Blocking { focus, chain: others }),
            Self::Engine(question) => question.with_participants(others).map(Self::Engine),
            Self::RecordedExecution { .. } | Self::SourceRead { .. } | Self::CurrentRequestWork { .. } => Some(self),
        }
    }
    /// What the login needs before the source answers this question.
    pub fn missing_right(&self) -> Option<Message> {
        match self {
            Self::SourceRead { focus } => focus.question.missing_right(),
            Self::Engine(question) => question.missing_right(),
            Self::RecordedExecution { .. } | Self::Blocking { .. } | Self::CurrentRequestWork { .. } => None,
        }
    }
    pub fn parent(&self) -> &DiagnosticEvidenceRef {
        match self.origin() {
            Origin::Execution(focus) => &focus.parent,
            Origin::Source(focus) => &focus.basis,
            Origin::Request(focus) => &focus.parent,
        }
    }
    pub fn target(&self) -> &CollectionTarget {
        match self.origin() {
            Origin::Execution(focus) => &focus.scope.target,
            Origin::Source(focus) => &focus.target,
            Origin::Request(focus) => &focus.target,
        }
    }
    pub fn selector(&self) -> RecipeSelector {
        match self {
            Self::RecordedExecution { focus } => focus.selector(),
            Self::SourceRead { focus } => focus.question.selector(),
            Self::Blocking { .. } => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
            Self::CurrentRequestWork { .. } => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
            Self::Engine(question) => RecipeSelector::Focused(question.recipe()),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::RecordedExecution { focus } => focus.is_valid(),
            Self::SourceRead { focus } => focus.is_valid(),
            Self::Blocking { focus, chain } => focus.starts_a_chain() && focus.accepts_chain(chain),
            Self::CurrentRequestWork { focus } => focus.is_current_request_work_focus(),
            Self::Engine(question) => question.is_valid(),
        }
    }
    pub fn activity_selection(&self) -> Option<CollectionSelection> {
        Some(match self {
            Self::RecordedExecution { focus } => focus.selection(),
            Self::SourceRead { .. } => return None,
            Self::Blocking { focus, chain } => CollectionSelection::blocking_chain(focus.clone(), chain.clone()),
            Self::CurrentRequestWork { focus } => {
                CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, focus.clone())
            }
            Self::Engine(question) => return question.selection(None),
        })
    }
    pub fn from_selection(selection: &CollectionSelection) -> Option<Self> {
        match selection {
            CollectionSelection::SourceRead { focus, .. } => Some(Self::SourceRead { focus: focus.clone() }),
            CollectionSelection::Activity { focus: Some(focus), chain } => {
                Some(Self::Blocking { focus: focus.clone(), chain: chain.clone() })
            }
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Native(dataset),
                input: Some(SnapshotInput::Focused { focus, partition }),
            } => EngineFocus::of_request(*dataset, focus, partition.as_deref()).map(Self::Engine),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestWork,
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
            } => Some(Self::CurrentRequestWork { focus: focus.clone() }),
            CollectionSelection::Snapshot { dataset, input: Some(SnapshotInput::Target(target)) } => {
                EngineFocus::of_target(target, *dataset).map(Self::Engine)
            }
            _ => None,
        }
    }
    pub fn matches_parent(
        &self,
        source: &CollectionDescription,
        original: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.is_valid()
            && self
                .activity_participant()
                .is_some_and(|participant| participant.matches_parent(source, original, reference))
            && match self {
                Self::Engine(question) => question
                    .whole_poll()
                    .is_none_or(|original| source.activity_read_context().is_ok_and(|context| context == *original)),
                _ => true,
            }
    }
    /// How often the answer has what this incident asked for. None if the question's own report says it, or if the read
    /// can't tell.
    pub fn found<'a>(
        &self,
        source: &CollectionDescription,
        records: impl IntoIterator<Item = &'a TelemetryRecord>,
    ) -> Result<Option<u32>> {
        let Some(read) = source.observation.snapshot() else { return Ok(None) };
        match self {
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => Ok(None),
            Self::Engine(question) => {
                let facts = records.into_iter().filter_map(|record| record.operational()?.body.engine_fact());
                question.found(&read.sources, &facts.collect::<Vec<_>>())
            }
        }
    }
    /// The words for what [`Self::found`] counted.
    pub fn finding(&self, found: Option<u32>) -> Option<Message> {
        match self {
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
            Self::Engine(question) => question.finding(found),
        }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let mut seen = Vec::new();
        let originals = match self {
            Self::SourceRead { focus } => focus.references().collect(),
            Self::Engine(question) => question.references(),
            // The others of a chain stand in the same original.
            Self::RecordedExecution { .. } | Self::Blocking { .. } | Self::CurrentRequestWork { .. } => {
                vec![self.parent()]
            }
        };
        originals.into_iter().filter(move |reference| {
            if seen.contains(reference) {
                false
            } else {
                seen.push(*reference);
                true
            }
        })
    }
}
