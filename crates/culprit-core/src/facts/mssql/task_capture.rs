//! Admit a local SQL Server allocation inventory and bind its checked participants at publication.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::{MssqlDataset, MssqlQuestion};

use super::{MssqlFact, bind_activity_point};
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::{request_work::task_space::TaskSpaceRead, row::invalid_data};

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
            input: None,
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
    let coverage = read.coverage()?;
    let TaskSpaceRead { context, snapshot, .. } = read;
    let description = match &request.selection {
        CollectionSelection::SourceRead { focus, execution } => {
            if !execution.matches_context(&context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            focus.snapshot_description(
                SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors),
                context,
                coverage,
            )?
        }
        CollectionSelection::Snapshot {
            dataset: dataset @ SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
            input: None,
        } => {
            let header = StateSnapshotDescription::single_source(*dataset, &context, coverage)?;
            CollectionDescription {
                target: context.target,
                partition: context.partition,
                source: snapshot.source,
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::local_resource(
                    header,
                    context.database_writable.ok_or_else(invalid_data)?,
                ),
            }
        }
        _ => return Err(invalid_data()),
    };
    let records = snapshot
        .observations
        .into_iter()
        .map(|row| {
            super::operational_capture::native_sample(
                &description.source,
                MssqlFact::TaskSpace(Box::new(row.map_request(bind_activity_point))),
            )
            .map(TelemetryRecord::Operational)
        })
        .collect::<Result<_>>()?;
    Ok(FrozenObservation { description, records })
}
pub fn bind_task_space_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = TaskSpaceRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<TaskSpaceRead, SourceReadMetrics>>> {
    task_space_request(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_task_space), request)
}
