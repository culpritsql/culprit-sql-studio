//! Implemented questions retain an exact original receipt; only request questions carry an Activity participant.
use crate::telemetry::NativeDataset;
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::SnapshotInput;
#[cfg(test)]
export_bindings!(DiagnosticFocus,);

use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, CollectionTarget, Deserialize,
    DiagnosticEvidenceRef, MssqlDiagnosticFocus, RecordedExecutionFocus, Serialize, TS,
};
use crate::telemetry::{
    CollectionSelection, DiagnosticEpisode, FocusedRecipeKind, RecipeSelector, SnapshotDataset, SnapshotSelectionFocus,
    SourceReadFocus, TelemetryRecord,
};
use culprit_model::{Result, i18n::Message};
use culprit_protocol::activity::AskedChain;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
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
    Mssql(MssqlDiagnosticFocus),
}

/// What a question starts from: a recorded execution, a saved source, or a request that was seen running.
enum Origin<'a> {
    Execution(&'a RecordedExecutionFocus),
    Source(&'a SourceReadFocus),
    Request(&'a ActivityRequestFocus),
}

impl DiagnosticFocus {
    fn origin(&self) -> Origin<'_> {
        match self {
            Self::RecordedExecution { focus } => Origin::Execution(focus),
            Self::SourceRead { focus } => Origin::Source(focus),
            Self::Blocking { focus, .. } | Self::CurrentRequestWork { focus } => Origin::Request(focus),
            Self::Mssql(focus) => Origin::Request(focus.participant()),
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
        }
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
            Self::Mssql(focus) => Some(focus.participant_mut()),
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
            Self::Mssql(focus) => RecipeSelector::Focused(FocusedRecipeKind::Mssql(focus.recipe())),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::RecordedExecution { focus } => focus.is_valid(),
            Self::SourceRead { focus } => focus.is_valid(),
            Self::Blocking { focus, chain } => focus.has_others_to_ask_about() && focus.accepts_chain(chain),
            Self::CurrentRequestWork { focus } => focus.is_current_request_work_focus(),
            Self::Mssql(focus) => focus.is_valid(),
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
            Self::Mssql(focus) => return Self::mssql_selection(focus, None),
        })
    }
    pub fn from_selection(selection: &CollectionSelection) -> Option<Self> {
        match selection {
            CollectionSelection::SourceRead { focus, .. } => Some(Self::SourceRead { focus: focus.clone() }),
            CollectionSelection::Activity { focus: Some(focus), chain } => {
                Some(Self::Blocking { focus: focus.clone(), chain: chain.clone() })
            }
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(dataset)),
                input: Some(SnapshotInput::Focused { focus, partition }),
            } => Self::from_mssql_selection(*dataset, focus, partition.as_ref()),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestWork,
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
            } => Some(Self::CurrentRequestWork { focus: focus.clone() }),
            CollectionSelection::Snapshot { dataset, input: Some(SnapshotInput::Target(target)) } => {
                target.selection_diagnostic_focus(*dataset)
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
                Self::Mssql(focus) => focus
                    .original_context()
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
        let bodies = records.into_iter().filter_map(|record| Some(&record.operational()?.body));
        match self {
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => Ok(None),
            Self::Mssql(focus) => focus.found(&read.sources, bodies.filter_map(|body| body.page_wait())),
        }
    }
    /// The words for what [`Self::found`] counted.
    pub fn finding(&self, found: Option<u32>) -> Option<Message> {
        match self {
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
            Self::Mssql(focus) => focus.finding(found),
        }
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let mut seen = Vec::new();
        let originals = match self {
            Self::SourceRead { focus } => focus.references().collect(),
            Self::Mssql(focus) => focus.references(),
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
