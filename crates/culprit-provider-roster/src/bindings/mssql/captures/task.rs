//! Admit a local SQL Server allocation inventory and bind its checked participants at publication.

use super::{CaptureBinding, MssqlFact, bind_activity_point};
use crate::mssql::telemetry::*;
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    activity::reads::held::telemetry::resources::TaskSpaceRequest, request_work::task_space::TaskSpaceRead,
    row::invalid_data,
};
use culprit_mssql_portable::capture::MssqlQuestion;

pub(crate) fn bind_task_space_snapshot(
    read: culprit_mssql::request_work::task_space::NativeTaskSpaceSnapshot,
) -> TaskSpaceSnapshot {
    TaskSpaceSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(|row| row.map_request(super::bind_activity_point)).collect(),
    }
}

const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::TemporarySpaceContributors);

impl CaptureBinding for TaskSpaceRequest {
    type Frame = TaskSpaceRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        match &request.selection {
            CollectionSelection::Snapshot {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
                input: None,
            } => Ok(Self(None)),
            CollectionSelection::SourceRead { .. } => {
                let (_, scope) = request.selection.local_read(QUESTION)?;
                Ok(Self(Some(scope.clone())))
            }
            _ => Err(invalid_data()),
        }
    }

    fn bind(read: TaskSpaceRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage()?;
        let TaskSpaceRead { context, snapshot, .. } = read;
        let description = match &request.selection {
            CollectionSelection::SourceRead { .. } => {
                let focus = request.selection.captured_read(&context, coverage.hidden_start.as_deref())?;
                culprit_core::adapter_capture::read_description(focus, QUESTION, context, coverage)?
            }
            CollectionSelection::Snapshot {
                dataset: dataset @ SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
                input: None,
            } => {
                let header = StateSnapshotDescription::single_source(*dataset, &context, coverage)?;
                CollectionDescription::of_read(
                    context.target,
                    context.partition,
                    snapshot.source,
                    SourceObservation::local_resource(header, context.database_writable.ok_or_else(invalid_data)?),
                )
            }
            _ => return Err(invalid_data()),
        };
        let records = snapshot
            .observations
            .into_iter()
            .map(|row| {
                super::operational::native_sample(
                    &description.source,
                    MssqlFact::TaskSpace(Box::new(row.map_request(bind_activity_point))),
                )
                .map(TelemetryRecord::Operational)
            })
            .collect::<Result<_>>()?;
        Ok(FrozenObservation { description, records })
    }
}
