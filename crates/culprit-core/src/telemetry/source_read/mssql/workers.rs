//! An authenticated point answers one worker-resource question without declaring exclusive cause or recovery.
use crate::{facts::MssqlFact, telemetry::source_read::VerifiedRead};
use culprit_model::error::Result;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;

pub(super) fn worker_starvation(read: VerifiedRead<'_>) -> Result<WorkerStarvationAnswer> {
    let (reference, point) =
        read.single_fact(|fact| if let MssqlFact::MssqlWorkerStarvation(point) = fact { Some(point) } else { None })?;
    WorkerStarvationAnswer::from_point(read.receipts, reference, point)
}
