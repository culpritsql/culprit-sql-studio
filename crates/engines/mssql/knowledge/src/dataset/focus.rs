//! A focused selection has one shape shared by recipe lookup and request admission.
use super::MssqlDataset;
use crate::request_work::participant::MssqlRequestFocus;
use culprit_model::{Result, locate_error};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    CollectionStop, CollectionSubject, SourcePartition,
    activity::{
        ActivityLock, ActivityRequestFocus, ActivityWaitFocus, AskedChain, RequestPoint, RequestSession,
        SnapshotSelectionFocus,
    },
};

pub enum FocusedSelection<'a, Row> {
    RequestMemory(&'a ActivityRequestFocus<Row>),
    CompilationAdmission(&'a ActivityRequestFocus<Row>, Option<&'a SourcePartition>),
    PageWait {
        focus: &'a ActivityWaitFocus<Row>,
        waiters: Option<&'a AskedChain>,
        partition: Option<&'a SourcePartition>,
    },
}

impl<'a, Row> FocusedSelection<'a, Row> {
    pub fn from_parts(
        dataset: MssqlDataset,
        focus: &'a SnapshotSelectionFocus<Row>,
        partition: Option<&'a SourcePartition>,
    ) -> Option<Self> {
        match (dataset, focus, partition) {
            (MssqlDataset::CurrentRequestMemory, SnapshotSelectionFocus::Request(request), None) => {
                Some(Self::RequestMemory(request))
            }
            (MssqlDataset::CompilerAdmission, SnapshotSelectionFocus::Request(request), partition) => {
                Some(Self::CompilationAdmission(request, partition))
            }
            (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait { focus, waiters }, partition) => {
                Some(Self::PageWait { focus, waiters: waiters.as_ref(), partition })
            }
            _ => None,
        }
    }

    pub fn recipe(&self) -> MssqlFocusedRecipeKind {
        match self {
            Self::RequestMemory(_) => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission(..) => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWait { .. } => MssqlFocusedRecipeKind::PageWait,
        }
    }
}

impl<N: RequestSession, L: ActivityLock> FocusedSelection<'_, RequestPoint<N, L>> {
    pub fn validate(&self, subject: &CollectionSubject) -> Result<()> {
        let valid = match *self {
            Self::RequestMemory(request) => {
                subject.require_database()?;
                request.is_request_memory_focus()
            }
            Self::CompilationAdmission(request, partition) => {
                if let Some(partition) = partition {
                    request.validate_shared_participant(subject, partition)?;
                } else {
                    subject.require_database()?;
                }
                request.is_compilation_admission_focus()
            }
            Self::PageWait { focus, waiters, partition } => {
                if let Some(partition) = partition {
                    focus.participant().validate_shared_participant(subject, partition)?;
                } else if *subject != CollectionSubject::Database {
                    return Err(locate_error!(CollectionStop::InvalidPage.error()));
                }
                focus.participant().target.engine() == crate::ID
                    && focus.is_valid()
                    && waiters.is_none_or(|waiters| focus.participant().accepts_chain(waiters))
            }
        };
        valid.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}
