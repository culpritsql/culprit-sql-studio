use super::capture_binding::CaptureBinding;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::catalog::reads::table_memory::capture::TableMemoryRequest;
use culprit_mssql::operations::table_memory::TableMemoryCoverage;
use culprit_mssql::{
    operations::table_memory::{TableMemoryFrame, TableMemoryOrigin},
    row::invalid_data,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlObjectIdentity;

fn table_memory_target(request: &CollectionRequest) -> Result<&MssqlObjectIdentity> {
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
    let coverage = metadata.coverage(u32::from(frame.point.is_some()));
    let scope = super::MssqlFact::TableMemoryScope {
        target: Box::new(target),
        metadata: Box::new(metadata),
        database_writable: context.database_writable.ok_or_else(invalid_data)?,
    };
    let observation = super::selected_snapshot::selected_observation(
        context,
        coverage,
        scope,
        frame.point.into_iter().map(|point| super::MssqlFact::MssqlTableMemory(Box::new(point))),
    )?;
    super::selected_snapshot::bounded_observation(observation, &request.budget)
}

impl CaptureBinding for TableMemoryRequest {
    type Frame = TableMemoryFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        table_memory_target(request).cloned().map(Self)
    }

    fn bind(frame: TableMemoryFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame, request)
    }
}
