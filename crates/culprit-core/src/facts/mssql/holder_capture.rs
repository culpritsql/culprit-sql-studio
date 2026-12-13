//! Own the admitted page/task receipt and its exact wire budget at the host boundary.

use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotInput;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{MssqlFact, bind_activity_point};
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::page_waits::holders::{HolderLookup, HolderRead, NativeHolderObservation};
use culprit_protocol::CollectionBudget;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn holder_selection(request: &CollectionRequest) -> Result<&PageTaskHolderFocus> {
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
        input: Some(SnapshotInput::Target(target)),
    } = &request.selection
    else {
        return Err(invalid());
    };
    let crate::facts::EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(focus)) = target.as_ref() else {
        return Err(invalid());
    };
    Ok(focus)
}

pub fn holder_request(request: &CollectionRequest) -> Result<HolderLookup> {
    request.validate()?;
    request.subject.require_database()?;
    holder_selection(request)?.lookup()
}

/// A provisional holder observation has the same encoded fields as a retained holder observation.
pub fn holder_wire_size(row: &NativeHolderObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

fn bind_holder_observation(
    row: NativeHolderObservation,
    context: &culprit_protocol::NativeReadContext,
    focus: &PageTaskHolderFocus,
    budget: &CollectionBudget,
) -> Result<PageTaskHolderObservation> {
    let observation = row.map_requests(bind_activity_point);
    if !focus.accepts_observation(context, &observation) {
        return Err(invalid());
    }
    let limit = culprit_mssql::request_work::page_waits::budget::record_limit(budget);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())?;
    Ok(observation)
}

fn bind_holder_read(read: HolderRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = holder_selection(request)?;
    let coverage = read.coverage();
    let HolderRead { context, observation, .. } = read;
    let observation = bind_holder_observation(observation, &context, focus, &request.budget)?;
    let record = TelemetryRecord::Operational(Observation::engine_sample(
        crate::source_id::PAGE_WAIT_TARGETS,
        observation.key()?,
        MssqlFact::PageTaskHolders(Box::new(observation)).into(),
    ));
    let scope = MssqlFact::PageTaskHoldersScope {
        focus: Box::new(focus.clone()),
        database_writable: context.database_writable,
    };
    let description =
        super::operational_capture::scoped_snapshot(context, MssqlDataset::PageTaskHolders, coverage, scope);
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_holder_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = HolderRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<HolderRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_holder_read), request)
}
