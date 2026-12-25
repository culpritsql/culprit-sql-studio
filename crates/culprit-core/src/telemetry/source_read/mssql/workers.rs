//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::{facts::native_fact, telemetry::source_read::answer::response::SourceReadResponse};
use culprit_model::error::Result;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;

impl SourceReadResponse<'_> {
    pub(super) fn worker_starvation(self) -> Result<WorkerStarvationAnswer> {
        let (reference, point) =
            self.single_fact(|body| native_fact!(body, Mssql(MssqlFact::MssqlWorkerStarvation)))?;
        WorkerStarvationAnswer::from_point(self.receipts, reference, point)
    }
}
