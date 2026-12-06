//! Attach the admitted worker question to a settled native task and request population.
use super::{MssqlFact, bind_activity_point};
use crate::{
    Observation, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::request_work::workers::{NativeWorkerStarvationPoint, WorkerReadScope};

fn invalid() -> crate::Error {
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
    let source = crate::source_id::WORKER_QUEUE;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if !execution.matches_context(&point.context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = point.map_requests(bind_activity_point);
    let complete = !point.tasks_limited
        && !point.waits_limited
        && point.requests.iter().all(MssqlWorkerRequest::is_qualified)
        && point.tasks.iter().all(|task| !task.worker_binding_unavailable());
    let key = point.key()?;
    let context = point.context.clone();
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation),
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(source.into(), 1, complete)],
            },
            focus.question,
            focus.key()?,
            Box::new(context),
        ),
    };
    let records = vec![TelemetryRecord::Operational(Observation::engine_sample(
        source,
        key,
        MssqlFact::MssqlWorkerStarvation(Box::new(point)).into(),
    ))];
    Ok(FrozenObservation { description, records })
}

pub fn bind_worker_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = NativeWorkerStarvationPoint, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<NativeWorkerStarvationPoint, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_worker_read, work), request)
}
