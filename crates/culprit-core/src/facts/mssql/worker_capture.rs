//! Attach the admitted worker question to a settled native task and request population.

use culprit_mssql_portable::capture::MssqlQuestion;

use super::{MssqlFact, bind_activity_point};
use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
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

pub fn prepare_worker_capture(request: &CollectionRequest) -> Result<FrozenBinding<NativeWorkerStarvationPoint>> {
    request.validate()?;
    Ok(FrozenBinding::new(request.clone(), bind_worker_read))
}
