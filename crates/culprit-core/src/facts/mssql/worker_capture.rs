//! Attach the admitted worker question to a settled native task and request population.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::{MssqlFact, bind_activity_point};
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::workers::{NativeWorkerStarvationPoint, WorkerReadScope};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn worker_request(request: &CollectionRequest) -> Result<WorkerReadScope> {
    request.validate()?;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if focus.question != SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation)
        || !execution.accepts_question(focus.question)
        || execution.target() != focus.target
    {
        return Err(invalid());
    }
    match execution.as_ref() {
        SourceReadExecutionScope::Local(scope) => Ok(WorkerReadScope::Local(scope.clone())),
        SourceReadExecutionScope::Shared(scope) => Ok(WorkerReadScope::Shared(scope.clone())),
        SourceReadExecutionScope::Logical(_) => Err(invalid()),
    }
}

fn bind_worker_read(point: NativeWorkerStarvationPoint, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if !execution.matches_context(&point.context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = point.map_requests(bind_activity_point);
    let description = focus.snapshot_description(
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        point.context.clone(),
        point.coverage(),
    )?;
    let record = super::operational_capture::native_sample(
        &description.source,
        MssqlFact::MssqlWorkerStarvation(Box::new(point)),
    )?;
    Ok(FrozenObservation { description, records: vec![TelemetryRecord::Operational(record)] })
}

pub fn bind_worker_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = NativeWorkerStarvationPoint, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<NativeWorkerStarvationPoint, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_worker_read), request)
}
