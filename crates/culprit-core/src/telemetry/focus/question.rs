//! Implemented questions retain an exact original receipt; only request questions carry an Activity participant.
use super::*;
use crate::telemetry::MssqlDataset;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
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
    PageWait {
        focus: Box<ActivityWaitFocus>,
    },
    PageWaitWriters {
        focus: Box<PageWaitWriterFocus>,
    },
    PageTaskHolders {
        focus: Box<PageTaskHolderFocus>,
    },
    RequestMemory {
        focus: Box<ActivityRequestFocus>,
    },
    CompilationAdmission {
        focus: Box<ActivityRequestFocus>,
    },
    CurrentRequestWork {
        focus: Box<ActivityRequestFocus>,
    },
    /// The incident participant justifies a bounded population lookup. It never makes other task rows this
    /// request's exclusive population; every result still names the exact earlier Activity capture.
    PageWaitTasks {
        focus: Box<ActivityRequestFocus>,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
}

impl DiagnosticFocus {
    pub fn activity_participant(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::SourceRead { .. } | Self::RecordedExecution { .. } => None,
            Self::PageWait { focus } => Some(&focus.participant),
            Self::PageWaitWriters { focus } => Some(&focus.waiter.participant),
            Self::PageTaskHolders { focus } => Some(&focus.participant),
            Self::Blocking { focus }
            | Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::CurrentRequestWork { focus }
            | Self::PageWaitTasks { focus, .. } => Some(focus),
        }
    }
    pub fn activity_participant_mut(&mut self) -> Option<&mut ActivityRequestFocus> {
        match self {
            Self::SourceRead { .. } | Self::RecordedExecution { .. } => None,
            Self::PageWait { focus } => Some(&mut focus.participant),
            Self::PageWaitWriters { focus } => Some(&mut focus.waiter.participant),
            Self::PageTaskHolders { focus } => Some(&mut focus.participant),
            Self::Blocking { focus }
            | Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::CurrentRequestWork { focus }
            | Self::PageWaitTasks { focus, .. } => Some(focus),
        }
    }
    pub fn parent(&self) -> &DiagnosticEvidenceRef {
        match self {
            Self::RecordedExecution { focus } => &focus.parent,
            Self::SourceRead { focus } => &focus.basis,
            Self::PageWait { focus } => &focus.participant.parent,
            Self::PageWaitWriters { focus } => &focus.waiter.participant.parent,
            Self::PageTaskHolders { focus } => &focus.participant.parent,
            Self::Blocking { focus }
            | Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::CurrentRequestWork { focus }
            | Self::PageWaitTasks { focus, .. } => &focus.parent,
        }
    }
    pub fn target(&self) -> &CollectionTarget {
        match self {
            Self::RecordedExecution { focus } => &focus.scope.target,
            Self::SourceRead { focus } => &focus.target,
            Self::PageWait { focus } => &focus.participant.target,
            Self::PageWaitWriters { focus } => &focus.waiter.participant.target,
            Self::PageTaskHolders { focus } => &focus.participant.target,
            Self::Blocking { focus }
            | Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::CurrentRequestWork { focus }
            | Self::PageWaitTasks { focus, .. } => &focus.target,
        }
    }
    pub fn page_wait(&self) -> Option<&ActivityWaitFocus> {
        match self {
            Self::PageWait { focus } => Some(focus),
            Self::PageWaitWriters { focus } => Some(&focus.waiter),
            _ => None,
        }
    }
    pub fn page_wait_mut(&mut self) -> Option<&mut ActivityWaitFocus> {
        match self {
            Self::PageWait { focus } => Some(focus),
            Self::PageWaitWriters { focus } => Some(&mut focus.waiter),
            _ => None,
        }
    }
    pub fn selector(&self) -> RecipeSelector {
        match self {
            Self::RecordedExecution { focus } => focus.selector(),
            Self::SourceRead { focus } => focus.question.selector(),
            Self::Blocking { .. } => RecipeSelector::Focused(FocusedRecipeKind::Blocking),
            Self::PageWait { .. } => RecipeSelector::Focused(FocusedRecipeKind::PageWait),
            Self::PageWaitWriters { .. } => RecipeSelector::Focused(FocusedRecipeKind::PageWaitWriters),
            Self::PageTaskHolders { .. } => RecipeSelector::Focused(FocusedRecipeKind::PageTaskHolders),
            Self::RequestMemory { .. } => RecipeSelector::Focused(FocusedRecipeKind::RequestMemory),
            Self::CompilationAdmission { .. } => RecipeSelector::Focused(FocusedRecipeKind::CompilationAdmission),
            Self::CurrentRequestWork { .. } => RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
            Self::PageWaitTasks { .. } => RecipeSelector::Focused(FocusedRecipeKind::PageWaitTasks),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::RecordedExecution { focus } => focus.is_valid(),
            Self::SourceRead { focus } => focus.is_valid(),
            Self::Blocking { focus } => focus.is_blocking_focus(),
            Self::PageWait { focus } => focus.is_valid(),
            Self::PageWaitWriters { focus } => focus.is_valid(),
            Self::PageTaskHolders { focus } => focus.is_valid(),
            Self::RequestMemory { focus } => focus.is_request_memory_focus(),
            Self::CompilationAdmission { focus } => focus.is_compilation_admission_focus(),
            Self::CurrentRequestWork { focus } => focus.is_current_request_work_focus(),
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                focus.is_page_wait_tasks_focus(original_context)
                    && ActivityRequestSelector::is_canonical(original_requests)
                    && original_requests.iter().any(|request| {
                        request.key == focus.original.key && request.statement_identity == focus.statement_identity
                    })
            }
        }
    }
    pub fn from_selection(selection: &CollectionSelection) -> Option<Self> {
        match selection {
            CollectionSelection::SourceRead { focus, .. } => Some(Self::SourceRead { focus: focus.clone() }),
            CollectionSelection::Activity { focus: Some(focus) } => Some(Self::Blocking { focus: focus.clone() }),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                source: None,
                focus: Some(SnapshotSelectionFocus::Wait(focus)),
                target: None,
                ..
            } => Some(Self::PageWait { focus: focus.clone() }),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            } => Some(Self::RequestMemory { focus: focus.clone() }),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::CurrentRequestWork,
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                partition: None,
            } => Some(Self::CurrentRequestWork { focus: focus.clone() }),
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
                source: None,
                focus: Some(SnapshotSelectionFocus::Request(focus)),
                target: None,
                ..
            } => Some(Self::CompilationAdmission { focus: focus.clone() }),
            CollectionSelection::Snapshot {
                dataset,
                source: None,
                focus: None,
                target: Some(target),
                partition: None,
            } => target.selection_diagnostic_focus(*dataset),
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
                Self::PageWaitTasks { original_context, .. } => {
                    NativeReadContext::from_activity(source).is_ok_and(|context| context == **original_context)
                }
                _ => true,
            }
    }

    /// Immutable prerequisites are authenticated and pinned before admission, including every original writer
    /// candidate. A request can occupy more than one role while retaining just one exact input receipt.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        let (page, candidates) = match self {
            Self::PageWaitWriters { focus } => (Some(&focus.page), focus.candidates.as_slice()),
            Self::PageTaskHolders { focus } => (Some(&focus.page), &[][..]),
            _ => (None, &[][..]),
        };
        let mut seen = Vec::new();
        let originals = match self {
            Self::SourceRead { focus } => focus.references().collect::<Vec<_>>(),
            _ => vec![self.parent()],
        };
        originals.into_iter().chain(page).chain(candidates.iter().map(|candidate| &candidate.parent)).filter(
            move |reference| {
                if seen.contains(reference) {
                    false
                } else {
                    seen.push(*reference);
                    true
                }
            },
        )
    }

    /// Shapes an unadmitted database question. Authentication, cost qualification and native guards remain mandatory.
    pub fn activity_selection(&self) -> Option<CollectionSelection> {
        Some(match self {
            Self::RecordedExecution { focus } => focus.selection(),
            Self::SourceRead { .. } => return None,
            Self::Blocking { focus } => CollectionSelection::focused_blocking(focus.clone()),
            Self::PageWait { focus } => CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                focus.clone(),
            ),
            Self::PageWaitWriters { focus } => focus.selection(),
            Self::PageTaskHolders { focus } => focus.selection(),
            Self::RequestMemory { focus } => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
                focus.clone(),
            ),
            Self::CompilationAdmission { focus } => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
                focus.clone(),
            ),
            Self::CurrentRequestWork { focus } => {
                CollectionSelection::focused_request_snapshot(SnapshotDataset::CurrentRequestWork, focus.clone())
            }
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                super::super::mssql::page_wait_tasks_selection(
                    focus.parent.capture_ref(),
                    original_context.clone(),
                    original_requests.clone(),
                )
            }
        })
    }
}

impl From<ActivityWaitFocus> for DiagnosticFocus {
    fn from(focus: ActivityWaitFocus) -> Self {
        Self::PageWait { focus: Box::new(focus) }
    }
}
