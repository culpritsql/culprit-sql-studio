//! Admit a local SQL Server allocation inventory and bind its checked participants at publication.

use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::{MssqlFact, bind_activity_point};
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::{request_work::task_space::TaskSpaceRead, row::invalid_data};
use culprit_protocol::SourcePartition;

pub fn bind_task_space_snapshot(
    read: culprit_mssql::request_work::task_space::NativeTaskSpaceSnapshot,
) -> TaskSpaceSnapshot {
    TaskSpaceSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(|row| row.map_request(super::bind_activity_point)).collect(),
    }
}

pub fn task_space_request(request: &CollectionRequest) -> Result<Option<culprit_protocol::LocalResourceReadScope>> {
    request.validate()?;
    request.subject.require_database()?;
    match &request.selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
            source: None,
            focus: None,
            target: None,
            partition: None,
        } => Ok(None),
        CollectionSelection::SourceRead { focus, execution }
            if focus.question == SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors) =>
        {
            let SourceReadExecutionScope::Local(scope) = execution.as_ref() else {
                return Err(invalid_data());
            };
            Ok(Some(scope.clone()))
        }
        _ => Err(invalid_data()),
    }
}
fn bind_task_space(read: TaskSpaceRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let TaskSpaceRead { context, snapshot, complete_scope, error_code } = read;
    let source = culprit_mssql::read_sources::activity::TASK_SPACE.id;
    if snapshot.source != source
        || !snapshot.is_valid()
        || snapshot.observed_from != context.observed_from
        || snapshot.observed_until != context.observed_until
    {
        return Err(invalid_data());
    }
    let count = u32::try_from(snapshot.observations.len()).map_err(|_| invalid_data())?;
    let mut coverage = StateSourceCoverage::observed(source.into(), count, complete_scope);
    coverage.error_code = error_code;
    let header = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
        observed_from: snapshot.observed_from,
        observed_until: snapshot.observed_until,
        records: count,
        sources: vec![coverage],
    };
    let target = context.target.clone();
    let (partition, observation) = match &request.selection {
        CollectionSelection::SourceRead { focus, execution } => {
            if !execution.matches_context(&context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            (
                SourcePartition::Target,
                SourceObservation::source_read(header, focus.question, focus.key()?, Box::new(context)),
            )
        }
        _ => (
            context.partition,
            SourceObservation::local_resource(header, context.database_writable.ok_or_else(invalid_data)?),
        ),
    };
    let records = snapshot
        .observations
        .into_iter()
        .map(|row| {
            let key = row.key()?;
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                source,
                key,
                MssqlFact::TaskSpace(Box::new(row.map_request(bind_activity_point))).into(),
            )))
        })
        .collect::<Result<_>>()?;
    let description = CollectionDescription {
        partition,
        target,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    Ok(FrozenObservation { description, records })
}
pub fn bind_task_space_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = TaskSpaceRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<TaskSpaceRead, W>>> {
    task_space_request(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_task_space, work), request)
}
