use crate::telemetry::NativeDataset;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::columnstore_rowgroups::ColumnstoreFrame;
use culprit_mssql::columnstore_rowgroups::SOURCE as MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget;

pub fn columnstore_target(request: &CollectionRequest) -> Result<&MssqlColumnstoreTarget> {
    let super::MssqlFact::ColumnstoreRowgroupsSelection(target) =
        super::selected_snapshot::selected_target(request, MssqlDataset::ColumnstoreRowgroups)?
    else {
        return Err(invalid_data());
    };
    Ok(target)
}

fn bind_frame(frame: ColumnstoreFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = frame.coverage(frame.rows.len() as u32);
    let ColumnstoreFrame { context, target, index_type, rows, .. } = frame;
    if columnstore_target(request)? != &target {
        return Err(CollectionStop::SourceChanged.error());
    }
    let records = rows
        .into_iter()
        .map(|point| {
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE,
                point.key()?,
                super::EngineFact::Mssql(super::MssqlFact::MssqlColumnstoreRowgroup(Box::new(point))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: records.len() as u32,
                sources: vec![coverage],
            },
            crate::facts::MssqlFact::ColumnstoreRowgroupsScope {
                target: Box::new(target),
                index_type,
                database_writable: context.database_writable.ok_or_else(invalid_data)?,
            },
        ),
    };
    super::selected_snapshot::bounded_observation(description, records, &request.budget)
}

pub fn bind_columnstore_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = ColumnstoreFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<ColumnstoreFrame, SourceReadMetrics>>> {
    columnstore_target(request)?;
    FrozenSource::new(BoundFrozenReader::new(reader, bind_frame), request)
}
