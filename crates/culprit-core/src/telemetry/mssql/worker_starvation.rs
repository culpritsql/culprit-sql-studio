//! The worker point over the host's own request rows.
use crate::telemetry::ActivityObservation;
use culprit_check_kit::incident_limit::Extent;

pub type MssqlWorkerRequest = culprit_mssql::request_work::workers::MssqlWorkerRequest<ActivityObservation>;
pub type MssqlWorkerStarvationPoint =
    culprit_mssql::request_work::workers::MssqlWorkerStarvationPoint<ActivityObservation>;

impl crate::Observation {
    /// Closed native descriptor validation precedes the positive condition. Counter names, totals on another
    /// population, missing/NULL fields and a task count cannot become worker queue pressure.
    pub(crate) fn mssql_waiting_for_a_worker(&self) -> Option<Extent> {
        if !self.is_valid() {
            return None;
        }
        match &self.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::Queue(queue))) => {
                queue.waiting_for_a_worker(self.source.as_str())
            }
            crate::ObservationBody::CounterSet(sample)
                if self.source == culprit_mssql::read_sources::resources::SCHEDULERS.id =>
            {
                culprit_mssql::resources::schedulers::waiting_for_a_worker(sample)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
