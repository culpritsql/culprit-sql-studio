use crate::{
    Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    serialization::{JsonSizeError, json_size},
    telemetry::*,
};
use culprit_mssql::{
    operations::table_memory::{MSSQL_TABLE_MEMORY_SOURCE, TableMemoryFrame, TableMemoryOrigin},
    row::invalid_data,
};

pub fn table_memory_target(request: &CollectionRequest) -> Result<&MssqlObjectIdentity> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Mssql(MssqlDataset::TableMemory),
        source: None,
        focus: None,
        target: Some(target),
        partition: None,
    } = &request.selection
    else {
        return Err(invalid_data());
    };
    let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemorySelection(target)) = target.as_ref() else {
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
                dataset: SnapshotDataset::Mssql(MssqlDataset::TableMemory),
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
    json_size(&(&description, &records), request.budget.total_bytes as usize).map_err(|error| match error {
        JsonSizeError::LimitExceeded => CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => invalid_data(),
    })?;
    Ok(FrozenObservation { description, records })
}

pub fn bind_table_memory_capture<W: Send + 'static>(
    native: Box<dyn culprit_read::NativeFrozenCapture<Frame = TableMemoryFrame, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<TableMemoryFrame, W>>> {
    table_memory_target(request)?;
    FrozenSource::new(BoundFrozenReader::new(native, bind_frame, work), request)
}
