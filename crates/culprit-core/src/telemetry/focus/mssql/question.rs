use crate::telemetry::NativeDataset;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
#[cfg(test)]
export_bindings!(MssqlDiagnosticFocus,);

use super::super::{
    ActivityRequestFocus, ActivityWaitFocus, CollectionDescription, Deserialize, DiagnosticEvidenceRef,
    DiagnosticFocus, Serialize, SourcePartition, TS,
};
use crate::telemetry::{
    CollectionSelection, DiagnosticEpisode, FocusedRecipeKind, PageTaskHolderFocus, PageWaitWriterFocus,
    RecipeSelector, SnapshotDataset, SnapshotSelectionFocus,
};
use culprit_mssql::request_work::page_waits::capture::ActivityPageRoster;
use culprit_mssql::request_work::page_waits::capture::ActivityRequestSelector;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::NativeReadContext;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(fixed = culprit_mssql_portable::ID)]
pub enum MssqlDiagnosticFocus {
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
    /// The incident participant justifies a bounded population lookup. It never makes other task rows this
    /// request's exclusive population; every result still names the exact earlier Activity capture.
    PageWaitTasks {
        focus: Box<ActivityRequestFocus>,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
}

impl MssqlDiagnosticFocus {
    pub(in crate::telemetry::focus) fn participant(&self) -> &ActivityRequestFocus {
        match self {
            Self::PageWait { focus } => &focus.participant,
            Self::PageWaitWriters { focus } => &focus.waiter.participant,
            Self::PageTaskHolders { focus } => &focus.participant,
            Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub(in crate::telemetry::focus) fn participant_mut(&mut self) -> &mut ActivityRequestFocus {
        match self {
            Self::PageWait { focus } => &mut focus.participant,
            Self::PageWaitWriters { focus } => &mut focus.waiter.participant,
            Self::PageTaskHolders { focus } => &mut focus.participant,
            Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub(in crate::telemetry::focus) fn selector(&self) -> RecipeSelector {
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(match self {
            Self::PageWait { .. } => MssqlFocusedRecipeKind::PageWait,
            Self::PageWaitWriters { .. } => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHolders { .. } => MssqlFocusedRecipeKind::PageTaskHolders,
            Self::RequestMemory { .. } => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission { .. } => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWaitTasks { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
        }))
    }
    pub(in crate::telemetry::focus) fn is_valid(&self) -> bool {
        match self {
            Self::PageWait { focus } => focus.is_valid(),
            Self::PageWaitWriters { focus } => focus.is_valid(),
            Self::PageTaskHolders { focus } => focus.is_valid(),
            Self::RequestMemory { focus } => focus.is_request_memory_focus(),
            Self::CompilationAdmission { focus } => focus.is_compilation_admission_focus(),
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                focus.is_page_wait_tasks_focus(original_context)
                    && ActivityRequestSelector::is_canonical(original_requests)
                    && original_requests.iter().any(|request| {
                        request.key == focus.original.key && request.statement_identity == focus.statement_identity
                    })
            }
        }
    }
    pub(in crate::telemetry::focus) fn activity_selection(&self) -> CollectionSelection {
        match self {
            Self::PageWait { focus } => CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                focus.clone(),
            ),
            Self::PageWaitWriters { focus } => crate::facts::mssql::page_wait_writers_selection(focus.clone()),
            Self::PageTaskHolders { focus } => crate::facts::mssql::page_task_holders_selection(focus.clone()),
            Self::RequestMemory { focus } => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                focus.clone(),
            ),
            Self::CompilationAdmission { focus } => CollectionSelection::focused_request_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                focus.clone(),
            ),
            Self::PageWaitTasks { focus, original_context, original_requests } => {
                crate::telemetry::mssql::page_wait_tasks_selection(
                    focus.parent.capture_ref(),
                    original_context.clone(),
                    original_requests.clone(),
                )
            }
        }
    }
    pub(in crate::telemetry::focus) fn matches_parent_context(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::PageWaitTasks { original_context, .. } => {
                source.activity_read_context().is_ok_and(|context| context == **original_context)
            }
            _ => true,
        }
    }
    pub(in crate::telemetry::focus) fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        let mut references = vec![&self.participant().parent];
        match self {
            Self::PageWaitWriters { focus } => {
                references.push(&focus.page);
                references.extend(focus.candidates.iter().map(|candidate| &candidate.parent));
            }
            Self::PageTaskHolders { focus } => references.push(&focus.page),
            _ => {}
        }
        references
    }
}
impl MssqlDiagnosticFocus {
    pub(in crate::telemetry::focus) fn from_dataset(
        dataset: MssqlDataset,
        focus: &SnapshotSelectionFocus,
        partitioned: bool,
    ) -> Option<DiagnosticFocus> {
        Some(DiagnosticFocus::Mssql(match (dataset, focus) {
            (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait(focus)) => {
                MssqlDiagnosticFocus::PageWait { focus: focus.clone() }
            }
            (MssqlDataset::CurrentRequestMemory, SnapshotSelectionFocus::Request(focus)) if !partitioned => {
                MssqlDiagnosticFocus::RequestMemory { focus: focus.clone() }
            }
            (MssqlDataset::CompilerAdmission, SnapshotSelectionFocus::Request(focus)) => {
                MssqlDiagnosticFocus::CompilationAdmission { focus: focus.clone() }
            }
            _ => return None,
        }))
    }
}

impl DiagnosticFocus {
    pub fn page_wait(&self) -> Option<&ActivityWaitFocus> {
        match self {
            Self::Mssql(MssqlDiagnosticFocus::PageWait { focus }) => Some(focus),
            Self::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus }) => Some(&focus.waiter),
            _ => None,
        }
    }
    pub fn page_wait_mut(&mut self) -> Option<&mut ActivityWaitFocus> {
        match self {
            Self::Mssql(MssqlDiagnosticFocus::PageWait { focus }) => Some(focus),
            Self::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus }) => Some(&mut focus.waiter),
            _ => None,
        }
    }
}
impl From<ActivityWaitFocus> for DiagnosticFocus {
    fn from(focus: ActivityWaitFocus) -> Self {
        Self::Mssql(MssqlDiagnosticFocus::PageWait { focus: Box::new(focus) })
    }
}

impl MssqlDiagnosticFocus {
    pub(crate) fn shared_selection(&self, partition: &SourcePartition) -> Option<CollectionSelection> {
        Some(match self {
            Self::PageWait { focus } => CollectionSelection::shared_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                focus.clone(),
                partition.clone(),
            ),
            Self::CompilationAdmission { focus } => CollectionSelection::shared_request_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                focus.clone(),
                partition.clone(),
            ),
            _ => return None,
        })
    }
}
impl DiagnosticFocus {
    pub fn population_participant(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::Mssql(MssqlDiagnosticFocus::PageWaitTasks { focus, .. }) => Some(focus),
            _ => None,
        }
    }
}

impl MssqlDiagnosticFocus {
    pub(crate) fn matches_episode_focus(&self, episode: &DiagnosticEpisode) -> bool {
        match self {
            Self::PageWait { focus } => episode.matches_page_wait_focus(focus),
            Self::PageWaitWriters { focus } => episode.matches_page_wait_writer_focus(focus),
            Self::PageTaskHolders { focus } => episode.matches_page_task_holder_focus(focus),
            Self::RequestMemory { focus } => episode.matches_request_memory_focus(focus),
            Self::CompilationAdmission { focus } => episode.matches_compilation_admission_focus(focus),

            Self::PageWaitTasks { focus, original_context, .. } => {
                episode.matches_page_wait_tasks_focus(focus, original_context)
            }
        }
    }
}
