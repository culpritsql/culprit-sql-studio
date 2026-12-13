//! A focused selection has one shape shared by recipe lookup and request admission.
use super::MssqlDataset;
use crate::request_work::participant::MssqlRequestFocus;
use culprit_model::{Result, locate_error};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    CollectionStop, CollectionSubject, SourcePartition,
    activity::{
        ActivityLock, ActivityRequestFocus, ActivityWaitFocus, RequestPoint, RequestSession, SnapshotSelectionFocus,
    },
};

pub enum FocusedSelection<'a, Row> {
    RequestMemory(&'a ActivityRequestFocus<Row>),
    CompilationAdmission(&'a ActivityRequestFocus<Row>, Option<&'a SourcePartition>),
    PageWait(&'a ActivityWaitFocus<Row>, Option<&'a SourcePartition>),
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
            (MssqlDataset::PageWaitTargets, SnapshotSelectionFocus::Wait(wait), partition) => {
                Some(Self::PageWait(wait, partition))
            }
            _ => None,
        }
    }

    pub fn recipe(&self) -> MssqlFocusedRecipeKind {
        match self {
            Self::RequestMemory(_) => MssqlFocusedRecipeKind::RequestMemory,
            Self::CompilationAdmission(..) => MssqlFocusedRecipeKind::CompilationAdmission,
            Self::PageWait(..) => MssqlFocusedRecipeKind::PageWait,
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
            Self::PageWait(wait, partition) => {
                if let Some(partition) = partition {
                    wait.participant().validate_shared_participant(subject, partition)?;
                } else if *subject != CollectionSubject::Database {
                    return Err(locate_error!(CollectionStop::InvalidPage.error()));
                }
                wait.participant().target.engine() == crate::ID && wait.is_valid()
            }
        };
        valid.then_some(()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}
