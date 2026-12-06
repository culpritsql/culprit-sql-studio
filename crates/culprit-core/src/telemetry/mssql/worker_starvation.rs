//! Bind the native worker point to its original read and the host activity index.
use super::{CollectionDescription, NativeReadContext, Observation, QueueKind, Result, SnapshotDataset};
use crate::telemetry::{
    ActivityEvidence, ActivityObservation, ActivityWaitClass, ActivityWaitOwner, DiagnosticOriginalCondition,
    SnapshotCaptureHeader, SourceObservation, SourceReadQuestion, TelemetryRecord,
};
use crate::telemetry::{MssqlDataset, MssqlQuestion};
use culprit_model::{ActivityScopeBasis, NativeActivityIdentity, SharedResourceIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_mssql::request_work::workers::{
    MAX_WORKER_REQUESTS, MAX_WORKER_TASKS, MAX_WORKER_WAITERS, MssqlWorkerBinding, MssqlWorkerTask, MssqlWorkerWait,
    WorkerContribution, WorkerContributionKind, mssql_lock_wait_type,
};
pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;
pub type WorkerBlockingContribution =
    culprit_mssql::request_work::workers::WorkerBlockingContribution<ActivityWaitOwner>;
pub type WorkerStarvationEvidence = culprit_mssql::request_work::workers::WorkerStarvationEvidence<ActivityWaitOwner>;

impl culprit_mssql::request_work::workers::WorkerRequestObservation for ActivityObservation {
    type BlockingOwner = ActivityWaitOwner;

    fn has_session_generation_authority(&self) -> bool {
        self.has_session_generation_authority()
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

    fn population_is_consistent(rows: &[MssqlWorkerRequest]) -> bool {
        ActivityEvidence::validate(&rows.iter().map(|row| row.observation.clone()).collect::<Vec<_>>()).is_ok()
    }
}

impl culprit_mssql::request_work::workers::WorkerBlockingOwner for ActivityWaitOwner {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn session(&self) -> Option<NativeActivityIdentity> {
        self.session()
    }
}

pub fn worker_starvation_evidence(point: &MssqlWorkerStarvationPoint) -> Result<WorkerStarvationEvidence> {
    WorkerStarvationEvidence::from_point(point, || {
        let index = crate::telemetry::activity::ActivityIndex::new(point.requests.iter().map(|row| &row.observation))?;
        Ok(move |session: &NativeActivityIdentity| index.has_session_generation_authority(session))
    })
}

/// Bounded Gold query detail; the entire native point remains retained and independently readable.
pub const MAX_PRESENTED_WORKER_ACTORS: usize = (crate::derived_diagnosis::MAX_DERIVED_QUERIES - 1) / 4;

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
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation)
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
            request.has_session_generation_authority()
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

/// The same source-free explanation is used by durable incident history and every Gold consumer.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct WorkerStarvationReport {
    pub context: NativeReadContext,
    pub worker_scope: SharedResourceIdentity,
    pub observed_at: String,
    pub source_state: crate::SourceState,
    pub evidence: WorkerStarvationEvidence,
    pub summary: String,
    pub mechanisms: Vec<String>,
    pub investigation: String,
    pub verify: String,
    pub limitations: Vec<String>,
}
