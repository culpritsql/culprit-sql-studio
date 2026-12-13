//! Attach the admitted worker question to a settled native task and request population.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::{MssqlFact, bind_activity_point};
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::workers::{NativeWorkerStarvationPoint, WorkerReadScope};
use culprit_protocol::SourcePartition;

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
    let source = crate::source_id::WORKER_QUEUE;
    let CollectionSelection::SourceRead { focus, execution } = &request.selection else { return Err(invalid()) };
    if !execution.matches_context(&point.context) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = point.map_requests(bind_activity_point);
    let complete = point.is_complete_scope();
    let key = point.key()?;
    let context = point.context.clone();
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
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

pub fn bind_worker_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = NativeWorkerStarvationPoint, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<NativeWorkerStarvationPoint, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_worker_read), request)
}
