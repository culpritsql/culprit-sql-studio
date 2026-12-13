//! Worker answers require a native process scope and a single authenticated worker-queue point.
pub mod incident;

use super::{SharedResourceReadScope, WORKER_QUEUE_SOURCE};
use crate::request_work::workers::{
    MssqlWorkerStarvationPoint, WorkerRequestObservation, WorkerStarvationEvidence,
    report::{self, WorkerStarvationReport},
    worker_point_key,
};
use culprit_model::{ObservationBounds, Result, SharedResourceIdentity, i18n::Message, locate_error};
use culprit_protocol::source_read::SharedReadAuthority;
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop, CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    LocalResourceReadScope, NativeReadContext, NativeRecordIdentity, SourcePartition, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct WorkerStarvationAnswer {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub point: DiagnosticEvidenceRef,
    pub worker_scope: SharedResourceIdentity,
    pub observed_at: String,
    pub source_state: culprit_model::coverage::SourceState,
    pub evidence: WorkerStarvationEvidence<ActivityWaitOwner>,
}
impl WorkerStarvationAnswer {
    pub fn is_valid(&self) -> bool {
        self.basis.is_valid()
            && self.result.is_valid()
            && self.point.is_valid()
            && self.result.capture != self.basis.capture
            && self.point.capture_ref() == self.result
            && self.point.row_ordinal == 0
            && self.matches_worker_scope()
            && ObservationBounds::new(&self.basis_context.observed_until, &self.result_context.observed_from).is_some()
            && self.worker_scope.is_valid()
            && self.worker_scope.engine == crate::ID
            && matches!(&self.result_context.partition,SourcePartition::InstanceLocal{member:Some(member),epoch:Some(_)} if member==&self.worker_scope)
            && ObservationBounds::new(&self.result_context.observed_from, &self.result_context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
            && self.point.stream == TelemetryStream::OperationalSamples
            && matches!(&self.point.native_key, NativeRecordIdentity::Operational {source,key}
                if source == WORKER_QUEUE_SOURCE && worker_point_key(&self.result_context, &self.observed_at)
                    .is_ok_and(|expected| key == &expected))
            && matches!(
                self.source_state,
                culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
            )
            && self.evidence.is_valid()
    }
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        [&self.basis, &self.point].into_iter()
    }

    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        std::iter::once(report::summary(&self.evidence)).chain(report::limitations(&self.evidence))
    }

    pub fn explain<Request: WorkerRequestObservation<BlockingOwner = ActivityWaitOwner>>(
        &self,
        point: &MssqlWorkerStarvationPoint<Request>,
    ) -> Result<WorkerStarvationReport> {
        if !self.is_valid()
            || point.context != self.result_context
            || point.worker_scope != self.worker_scope
            || point.observed_at != self.observed_at
            || WorkerStarvationEvidence::from_point(point)? != self.evidence
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(report::render(
            self.result_context.clone(),
            self.worker_scope.clone(),
            self.observed_at.clone(),
            self.source_state,
            self.evidence.clone(),
        ))
    }

    fn matches_worker_scope(&self) -> bool {
        match &self.result_context.target {
            CollectionTarget::Shared(_) => SharedResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_context(&self.basis_context)),
            _ => LocalResourceReadScope::from_context(&self.result_context)
                .is_ok_and(|scope| scope.matches_original_context(&self.basis_context)),
        }
    }
}
