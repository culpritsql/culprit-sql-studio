use super::capture_binding::CaptureBinding;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::columnstore_rowgroups::ColumnstoreFrame;
use culprit_mssql::row::invalid_data;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget;

fn columnstore_target(request: &CollectionRequest) -> Result<&MssqlColumnstoreTarget> {
    let super::MssqlFact::ColumnstoreRowgroupsSelection(target) =
        super::selected_snapshot::selected_target(request, MssqlDataset::ColumnstoreRowgroups)?
    else {
        return Err(invalid_data());
    };
    Ok(target)
}

fn bind_frame(frame: ColumnstoreFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = frame.coverage(u32::try_from(frame.rows.len()).map_err(|_| invalid_data())?);
    let ColumnstoreFrame { context, target, index_type, rows, .. } = frame;
    if columnstore_target(request)? != &target {
        return Err(CollectionStop::SourceChanged.error());
    }
    let scope = super::MssqlFact::ColumnstoreRowgroupsScope {
        target: Box::new(target),
        index_type,
        database_writable: context.database_writable.ok_or_else(invalid_data)?,
    };
    let observation = super::selected_snapshot::selected_observation(
        context,
        coverage,
        scope,
        rows.into_iter().map(|point| super::MssqlFact::MssqlColumnstoreRowgroup(Box::new(point))),
    )?;
    super::selected_snapshot::bounded_observation(observation, &request.budget)
}

impl CaptureBinding for MssqlColumnstoreTarget {
    type Frame = ColumnstoreFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        columnstore_target(request).cloned()
    }

    fn bind(frame: ColumnstoreFrame, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_frame(frame, request)
    }
}
