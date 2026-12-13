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
    CollectionSelection, FocusedRecipeKind, RecipeSelector, SnapshotDataset, SnapshotSelectionFocus, SourceReadFocus,
};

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
    },
    CurrentRequestWork {
        focus: Box<ActivityRequestFocus>,
    },
    #[serde(untagged)]
    Mssql(MssqlDiagnosticFocus),
}

impl DiagnosticFocus {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::RecordedExecution { .. }
            | Self::SourceRead { .. }
            | Self::Blocking { .. }
            | Self::CurrentRequestWork { .. } => None,
        }
    }

    pub fn activity_participant(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::RecordedExecution { .. } | Self::SourceRead { .. } => None,
            Self::Blocking { focus } | Self::CurrentRequestWork { focus } => Some(focus),
            Self::Mssql(focus) => Some(focus.participant()),
        }
    }
    pub fn activity_participant_mut(&mut self) -> Option<&mut ActivityRequestFocus> {
        match self {
            Self::RecordedExecution { .. } | Self::SourceRead { .. } => None,
            Self::Blocking { focus } | Self::CurrentRequestWork { focus } => Some(focus),
            Self::Mssql(focus) => Some(focus.participant_mut()),
        }
    }
    pub fn parent(&self) -> &DiagnosticEvidenceRef {
        match self {
            Self::RecordedExecution { focus } => &focus.parent,
            Self::SourceRead { focus } => &focus.basis,
            Self::Blocking { focus } | Self::CurrentRequestWork { focus } => &focus.parent,
            Self::Mssql(focus) => &focus.participant().parent,
        }
    }
    pub fn target(&self) -> &CollectionTarget {
        match self {
            Self::RecordedExecution { focus } => &focus.scope.target,
            Self::SourceRead { focus } => &focus.target,
            Self::Blocking { focus } | Self::CurrentRequestWork { focus } => &focus.target,
            Self::Mssql(focus) => &focus.participant().target,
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
            Self::Blocking { focus } => focus.is_blocking_focus(),
            Self::CurrentRequestWork { focus } => focus.is_current_request_work_focus(),
            Self::Mssql(focus) => focus.is_valid(),
        }
    }
    pub fn activity_selection(&self) -> Option<CollectionSelection> {
        Some(match self {
            Self::RecordedExecution { focus } => focus.selection(),
            Self::SourceRead { .. } => return None,
            Self::Blocking { focus } => CollectionSelection::focused_blocking(focus.clone()),
            Self::CurrentRequestWork { focus } => {
                CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, focus.clone())
            }
            Self::Mssql(focus) => return Self::mssql_selection(focus, None),
        })
    }
    pub fn from_selection(selection: &CollectionSelection) -> Option<Self> {
        match selection {
            CollectionSelection::SourceRead { focus, .. } => Some(Self::SourceRead { focus: focus.clone() }),
            CollectionSelection::Activity { focus: Some(focus) } => Some(Self::Blocking { focus: focus.clone() }),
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
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let mut seen = Vec::new();
        let originals = match self {
            Self::SourceRead { focus } => focus.references().collect(),
            Self::Mssql(focus) => focus.references(),
            _ => vec![self.parent()],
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
