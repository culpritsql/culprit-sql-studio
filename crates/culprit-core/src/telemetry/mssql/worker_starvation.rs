//! Bind the native worker point to its original read and the admitted generation authority.
use super::{CollectionDescription, SnapshotDataset};
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    ActivityObservation, DiagnosticOriginalCondition, SnapshotCaptureHeader, SourceObservation, SourceReadQuestion,
    TelemetryRecord,
};
use culprit_model::ActivityScopeBasis;
use culprit_mssql::operations::queues::QueueKind;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};
use culprit_protocol::{ActivityWaitClass, ActivityWaitOwner};

pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;
impl culprit_mssql::request_work::workers::WorkerRequestObservation for ActivityObservation {
    type BlockingOwner = ActivityWaitOwner;

    fn has_session_generation_authority(&self) -> bool {
        self.has_session_generation_authority_for_profile(crate::engines::native_policy::mssql())
    }

    fn is_worker_queue_wait(&self) -> bool {
        self.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::WorkerQueue))
    }

    fn lock_owners(&self) -> &[ActivityWaitOwner] {
        if self.waiting_on_lock == Some(true) {
            self.wait.as_ref().map_or(&[], |wait| wait.owners.as_slice())
        } else {
            &[]
        }
    }
}

pub fn worker_point_fits_source(point: &MssqlWorkerStarvationPoint, source: &CollectionDescription) -> bool {
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::SourceRead(header)),
        scope: Some(_),
    } = &source.observation
    else {
        return false;
    };
    point.is_valid()
        && source.observation.source_read_question() == Some(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation))
        && header.execution.as_ref() == &point.context
        && snapshot.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation))
        && snapshot.records == 1
        && source.source == crate::source_id::WORKER_QUEUE
}

impl crate::Observation {
    /// Closed native descriptor validation precedes the positive condition. Counter names, totals on another
    /// population, missing/NULL fields and a task count cannot become worker queue pressure.
    pub(in crate::telemetry) fn has_positive_worker_queue(&self) -> bool {
        if !self.is_valid() {
            return false;
        }
        match &self.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) => {
                self.source == crate::source_id::WORKER_QUEUE
                    && queue.kind == QueueKind::WorkerTasks
                    && queue.count.parse::<u64>().is_ok_and(|count| count > 0)
            }
            crate::ObservationBody::CounterSet(sample) if self.source == crate::source_id::SCHEDULERS => {
                culprit_mssql::resources::schedulers::positive_worker_queue(sample)
            }
            _ => false,
        }
    }
}

pub(in crate::telemetry) fn original_worker_queue_matches(
    source: &CollectionDescription,
    row: &TelemetryRecord,
) -> bool {
    match row {
        TelemetryRecord::Activity(request) => {
            request.has_session_generation_authority_for_engine(&source.target.engine())
                && request.statement_identity.is_some()
                && request.scope == ActivityScopeBasis::RequestDatabase
                && request.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::WorkerQueue))
        }
        TelemetryRecord::Operational(_) => matches!(
            DiagnosticOriginalCondition::from_record(source, row),
            Some(DiagnosticOriginalCondition::MssqlWorkerQueue)
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
