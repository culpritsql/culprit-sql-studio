//! What Core still asks about SQL Server's own questions, until its page investigation is with the engine too.
use super::super::{ActivityObservation, ActivityRequestFocus, ActivityWaitFocus, DiagnosticFocus, EngineFocus};
use crate::telemetry::{DiagnosticEpisode, PageTaskHolderFocus, PageWaitWriterFocus};
use culprit_mssql::own_focus;
use culprit_protocol::NativeReadContext;

pub type MssqlDiagnosticFocus = culprit_mssql::focused_recipe::diagnostic::MssqlDiagnosticFocus<ActivityObservation>;

impl DiagnosticFocus {
    pub fn page_wait(&self) -> Option<&ActivityWaitFocus> {
        match self {
            Self::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWait { focus, .. })) => Some(focus),
            Self::Engine(EngineFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus })) => Some(&focus.waiter),
            _ => None,
        }
    }
}

impl From<ActivityWaitFocus> for DiagnosticFocus {
    fn from(focus: ActivityWaitFocus) -> Self {
        Self::own(MssqlDiagnosticFocus::PageWait { focus: Box::new(focus), waiters: None })
    }
}

impl DiagnosticEpisode {
    pub fn matches_page_wait_focus(&self, focus: &ActivityWaitFocus) -> bool {
        own_focus::asks_about_page(self, focus) && self.is_valid()
    }

    pub fn matches_page_wait_writer_focus(&self, focus: &PageWaitWriterFocus) -> bool {
        own_focus::asks_about_writers(self, focus) && self.is_valid()
    }

    pub fn matches_page_task_holder_focus(&self, focus: &PageTaskHolderFocus) -> bool {
        own_focus::asks_about_holders(self, focus) && self.is_valid()
    }

    pub fn matches_request_memory_focus(&self, focus: &ActivityRequestFocus) -> bool {
        own_focus::asks_about_memory(self, focus) && self.is_valid()
    }

    pub fn matches_compilation_admission_focus(&self, focus: &ActivityRequestFocus) -> bool {
        own_focus::asks_about_compiling(self, focus) && self.is_valid()
    }

    pub fn matches_page_wait_tasks_focus(&self, focus: &ActivityRequestFocus, context: &NativeReadContext) -> bool {
        own_focus::asks_about_tasks(self, focus, context) && self.is_valid()
    }
}
