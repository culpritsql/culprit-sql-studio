//! Attach the admitted worker question to a settled native task and request population.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlQuestion;

use super::{MssqlFact, bind_activity_point};
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_mssql::request_work::workers::{NativeWorkerStarvationPoint, WorkerReadScope};

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation);

pub fn worker_request(request: &CollectionRequest) -> Result<WorkerReadScope> {
    request.validate()?;
    let (focus, execution) = request.selection.selected_read(QUESTION)?;
    WorkerReadScope::for_target(&focus.target, execution)
}

fn bind_worker_read(point: NativeWorkerStarvationPoint, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = request.selection.captured_read(&point.context)?;
    let point = point.map_requests(bind_activity_point);
    let description = focus.snapshot_description(QUESTION, point.context.clone(), point.coverage())?;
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
