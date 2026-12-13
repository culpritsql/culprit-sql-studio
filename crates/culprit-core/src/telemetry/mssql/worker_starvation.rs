//! Bind the native worker point to its original read and the admitted generation authority.
use crate::telemetry::{ActivityObservation, CollectionDescription, SourceReadQuestion};
use culprit_mssql_portable::capture::MssqlQuestion;

pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;
pub fn worker_point_fits_source(point: &MssqlWorkerStarvationPoint, source: &CollectionDescription) -> bool {
    source.bound_read_snapshot(SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)).is_some_and(
        |(snapshot, header)| {
            snapshot.records == 1
                && source.source == crate::source_id::WORKER_QUEUE
                && header.execution.as_ref() == &point.context
                && point.is_valid()
        },
    )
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
                queue.has_waiting_workers(self.source.as_str())
            }
            crate::ObservationBody::CounterSet(sample) if self.source == crate::source_id::SCHEDULERS => {
                culprit_mssql::resources::schedulers::positive_worker_queue(sample)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests;
