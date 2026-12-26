//! Borrowed views used to verify a focused capture against its original evidence.

use super::MssqlFact;
use crate::ObservationBody;
use crate::facts::EngineFact;
use crate::telemetry::*;

pub fn focused_request_memory(
    snapshot: StateSnapshotDescription,
    result: impl Into<Box<ActivityRequestMemoryFocusResult>>,
) -> SourceObservation {
    SourceObservation::engine_snapshot(snapshot, MssqlFact::FocusedRequestMemoryScope { result: result.into() })
}

impl CollectionDescription {
    pub fn focused_request_memory_result(
        &self,
    ) -> Option<(&StateSnapshotDescription, &ActivityRequestMemoryFocusResult)> {
        match &self.observation {
            SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::FocusedRequestMemoryScope { result })),
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    pub(crate) fn investigation_snapshot(&self) -> Option<&MssqlFact> {
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } => Some(fact),
            _ => None,
        }
    }

    pub fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult> {
        let fact = self.investigation_snapshot()?;
        let result = fact.page_wait_focus_result()?;
        fact.snapshot_scope_covers_request(self.observation.snapshot()?).then_some(result)
    }

    pub fn page_wait_writer_focus(&self) -> Option<&PageWaitWriterFocus> {
        match self.investigation_snapshot()? {
            MssqlFact::PageWaitWritersScope { focus, .. } => Some(focus),
            _ => None,
        }
    }

    pub fn page_task_holder_focus(&self) -> Option<&PageTaskHolderFocus> {
        match self.investigation_snapshot()? {
            MssqlFact::PageTaskHoldersScope { focus, .. } => Some(focus),
            _ => None,
        }
    }

    pub fn focused_compilation_admission(&self) -> Option<&ActivityCompilationAdmissionFocusResult> {
        match self.investigation_snapshot()? {
            MssqlFact::FocusedCompilationAdmissionScope { result } => Some(result),
            _ => None,
        }
    }
}

impl ObservationBody {
    pub fn page_wait(&self) -> Option<&PageWaitObservation> {
        match self {
            Self::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))) => Some(page),
            _ => None,
        }
    }

    pub fn execution_grant(&self) -> Option<&ExecutionGrantObservation> {
        match self {
            Self::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) => Some(grant),
            _ => None,
        }
    }
}
