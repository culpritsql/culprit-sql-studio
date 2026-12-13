use crate::telemetry::NativeDataset;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::operations::table_memory::TableMemoryCoverage;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql::{
    operations::table_memory::{MSSQL_TABLE_MEMORY_SOURCE, TableMemoryFrame, TableMemoryOrigin},
    row::invalid_data,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlObjectIdentity;

pub fn table_memory_target(request: &CollectionRequest) -> Result<&MssqlObjectIdentity> {
    let super::MssqlFact::TableMemorySelection(target) =
        super::selected_snapshot::selected_target(request, MssqlDataset::TableMemory)?
    else {
        return Err(invalid_data());
    };
    Ok(target)
}

fn bind_frame(frame: TableMemoryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let TableMemoryOrigin { context, target, metadata } = frame.origin;
    if table_memory_target(request)? != &target {
        return Err(CollectionStop::SourceChanged.error());
    }
    let records = frame
        .point
        .into_iter()
        .map(|point| {
            Ok(TelemetryRecord::Operational(crate::Observation::sample(
                MSSQL_TABLE_MEMORY_SOURCE,
                point.key()?,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlTableMemory(Box::new(point)),
                )),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = metadata.coverage(records.len() as u32);
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: MSSQL_TABLE_MEMORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: records.len() as u32,
                sources: vec![outcome],
            },
            crate::facts::MssqlFact::TableMemoryScope {
                target: Box::new(target),
                metadata: Box::new(metadata),
                database_writable: context.database_writable.ok_or_else(invalid_data)?,
            },
        ),
    };
    super::selected_snapshot::bounded_observation(description, records, &request.budget)
}

pub fn bind_table_memory_capture(
    native: Box<dyn culprit_read::NativeFrozenCapture<Frame = TableMemoryFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<TableMemoryFrame, SourceReadMetrics>>> {
    table_memory_target(request)?;
    FrozenSource::new(BoundFrozenReader::new(native, bind_frame), request)
}
