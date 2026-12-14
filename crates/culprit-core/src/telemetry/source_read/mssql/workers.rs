//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::telemetry::source_read::{answer::response::SourceReadResponse, invalid};
use culprit_model::error::Result;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;

impl SourceReadResponse<'_> {
    pub(super) fn worker_starvation(self) -> Result<WorkerStarvationAnswer> {
        let (reference, observation) = self.single_point()?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlWorkerStarvation(point),
        )) = &observation.body
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        WorkerStarvationAnswer::from_point(self.receipts, reference, point)
    }
}
