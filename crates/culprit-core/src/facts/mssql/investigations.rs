//! Borrowed views used to verify a focused capture against its original evidence.

use super::MssqlFact;
use crate::ObservationBody;
use crate::facts::EngineFact;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub struct PageWaitTargetCapture<'a> {
    pub original_activity: Option<&'a DiagnosticCaptureRef>,
}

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

    fn investigation_snapshot(&self) -> Option<&MssqlFact> {
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } => Some(fact),
            _ => None,
        }
    }

    pub fn page_wait_targets(&self) -> Option<PageWaitTargetCapture<'_>> {
        match self.investigation_snapshot()? {
            MssqlFact::PageWaitTargetsScope { original_activity, .. } => {
                Some(PageWaitTargetCapture { original_activity: original_activity.as_ref() })
            }
            _ => None,
        }
    }

    pub fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult> {
        let fact = self.investigation_snapshot()?;
        let MssqlFact::FocusedPageWaitScope { result } = fact else { return None };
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
    pub(crate) fn compiler_waiter(&self) -> Option<&CompilerWaiterObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::CompilerWaiter(point))) = self else { return None };
        Some(point)
    }

    pub fn page_wait(&self) -> Option<&PageWaitObservation> {
        match self {
            Self::Engine(EngineFact::Mssql(MssqlFact::PageWait(page))) => Some(page),
            _ => None,
        }
    }

    pub(crate) fn page_wait_writers(&self) -> Option<&PageWaitWriterObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::PageWaitWriters(point))) = self else { return None };
        Some(point)
    }

    pub(crate) fn page_task_holders(&self) -> Option<&PageTaskHolderObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::PageTaskHolders(point))) = self else { return None };
        Some(point)
    }

    pub fn execution_grant(&self) -> Option<&ExecutionGrantObservation> {
        match self {
            Self::Engine(EngineFact::Mssql(MssqlFact::ExecutionGrant(grant))) => Some(grant),
            _ => None,
        }
    }
}

impl PageWaitWriterFocus {
    pub fn blocking_contexts_from_originals(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        frame: &ActivityFrameEvidence<'_>,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let page = record
            .operational()
            .and_then(|row| row.body.page_wait())
            .ok_or_else(|| DeliveryProblem::Integrity.error())?;
        if !self.matches_activity_frame(frame) || !self.matches_page(source, page, &self.page) {
            return Err(DeliveryProblem::Integrity.error());
        }
        let participation = crate::page_wait_blocking_participation(source, page, self.waiter.participant(), frame)?;
        Ok(participation.references().cloned().collect())
    }
}

impl PageTaskHolderFocus {
    pub fn authenticates_originals(
        &self,
        source: &CollectionDescription,
        record: &TelemetryRecord,
        frame: &ActivityFrameEvidence<'_>,
    ) -> bool {
        source.page_wait_targets().is_some_and(|parent| {
            parent.original_activity.is_none_or(|activity| *activity == self.participant.parent.capture_ref())
        }) && self.matches_activity_frame(frame)
            && record
                .operational()
                .and_then(|row| row.body.page_wait())
                .is_some_and(|page| self.matches_page(source, page, &self.page))
    }
}
