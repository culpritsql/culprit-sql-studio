//! SQL Server follow-up questions preserve the precise earlier request, including every
//! selected participant and page receipt when moving from one lookup to the next.
use super::MssqlFocusedRecipeKind;
use crate::dataset::FocusedSelection;
use crate::request_work::{
    page_waits::{
        capture::{ActivityPageRoster, ActivityRequestSelector},
        focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    },
    participant::MssqlRequestFocus,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeReadContext,
    activity::{ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MssqlDiagnosticFocus<Row> {
    PageWait {
        focus: Box<ActivityWaitFocus<Row>>,
    },
    PageWaitWriters {
        focus: Box<PageWaitWriterFocus<Row>>,
    },
    PageTaskHolders {
        focus: Box<PageTaskHolderFocus<Row>>,
    },
    RequestMemory {
        focus: Box<ActivityRequestFocus<Row>>,
    },
    CompilationAdmission {
        focus: Box<ActivityRequestFocus<Row>>,
    },
    /// The incident participant justifies a bounded population lookup. It never makes other task rows this
    /// request's exclusive population; every result still names the exact earlier Activity capture.
    PageWaitTasks {
        focus: Box<ActivityRequestFocus<Row>>,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
}

impl<Row> MssqlDiagnosticFocus<Row> {
    pub fn participant(&self) -> &ActivityRequestFocus<Row> {
        match self {
            Self::PageWait { focus } => &focus.participant,
            Self::PageWaitWriters { focus } => &focus.waiter.participant,
            Self::PageTaskHolders { focus } => &focus.participant,
            Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub fn participant_mut(&mut self) -> &mut ActivityRequestFocus<Row> {
        match self {
            Self::PageWait { focus } => &mut focus.participant,
            Self::PageWaitWriters { focus } => &mut focus.waiter.participant,
            Self::PageTaskHolders { focus } => &mut focus.participant,
            Self::RequestMemory { focus }
            | Self::CompilationAdmission { focus }
            | Self::PageWaitTasks { focus, .. } => focus,
        }
    }
    pub fn recipe(&self) -> MssqlFocusedRecipeKind {
        match self {
            Self::PageWait { .. } => MssqlFocusedRecipeKind::PageWait,
            Self::PageWaitWriters { .. } => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHolders { .. } => MssqlFocusedRecipeKind::PageTaskHolders,
            Self::RequestMemory { .. } => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission { .. } => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWaitTasks { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
        }
    }

    pub fn original_context(&self) -> Option<&NativeReadContext> {
        if let Self::PageWaitTasks { original_context, .. } = self { Some(original_context) } else { None }
    }

    pub fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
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

impl<N: RequestSession, L: ActivityLock> MssqlDiagnosticFocus<RequestPoint<N, L>> {
    pub fn is_valid(&self) -> bool {
        if self.participant().target.engine() != crate::ID {
            return false;
        }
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
}

impl<Row: Clone> From<FocusedSelection<'_, Row>> for MssqlDiagnosticFocus<Row> {
    fn from(selection: FocusedSelection<'_, Row>) -> Self {
        match selection {
            FocusedSelection::RequestMemory(request) => Self::RequestMemory { focus: Box::new(request.clone()) },
            FocusedSelection::CompilationAdmission(request, _) => {
                Self::CompilationAdmission { focus: Box::new(request.clone()) }
            }
            FocusedSelection::PageWait(wait, _) => Self::PageWait { focus: Box::new(wait.clone()) },
        }
    }
}
