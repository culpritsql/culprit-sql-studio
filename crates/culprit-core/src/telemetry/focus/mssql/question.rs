//! Bind the SQL Server focused recipe to the host's collection and diagnostic unions.
use super::super::{ActivityObservation, ActivityRequestFocus, ActivityWaitFocus, DiagnosticFocus};
use crate::telemetry::{CollectionSelection, DiagnosticEpisode, SnapshotSelectionFocus};
use culprit_mssql::dataset::{FocusedSelection, MssqlDataset};
use culprit_protocol::SourcePartition;

pub type MssqlDiagnosticFocus = culprit_mssql::focused_recipe::diagnostic::MssqlDiagnosticFocus<ActivityObservation>;

impl DiagnosticFocus {
    pub(in crate::telemetry::focus) fn from_mssql_selection(
        dataset: MssqlDataset,
        focus: &SnapshotSelectionFocus,
        partition: Option<&SourcePartition>,
    ) -> Option<Self> {
        FocusedSelection::from_parts(dataset, focus, partition).map(|selection| Self::Mssql(selection.into()))
    }

    pub(crate) fn mssql_selection(
        focus: &MssqlDiagnosticFocus,
        partition: Option<&SourcePartition>,
    ) -> Option<CollectionSelection> {
        crate::facts::MssqlFact::diagnostic_selection(focus, partition)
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

impl DiagnosticFocus {
    pub fn population_participant(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::Mssql(MssqlDiagnosticFocus::PageWaitTasks { focus, .. }) => Some(focus),
            _ => None,
        }
    }
}

impl DiagnosticEpisode {
    pub(crate) fn matches_mssql_focus(&self, focus: &MssqlDiagnosticFocus) -> bool {
        match focus {
            MssqlDiagnosticFocus::PageWait { focus } => self.matches_page_wait_focus(focus),
            MssqlDiagnosticFocus::PageWaitWriters { focus } => self.matches_page_wait_writer_focus(focus),
            MssqlDiagnosticFocus::PageTaskHolders { focus } => self.matches_page_task_holder_focus(focus),
            MssqlDiagnosticFocus::RequestMemory { focus } => self.matches_request_memory_focus(focus),
            MssqlDiagnosticFocus::CompilationAdmission { focus } => self.matches_compilation_admission_focus(focus),

            MssqlDiagnosticFocus::PageWaitTasks { focus, original_context, .. } => {
                self.matches_page_wait_tasks_focus(focus, original_context)
            }
        }
    }
}
