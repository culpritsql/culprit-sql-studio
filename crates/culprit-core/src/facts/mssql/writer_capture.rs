//! Keep the sealed candidate roster and canonical size checks with the host's writer question.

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
use culprit_mssql::request_work::page_waits::writers::{NativeWriterObservation, WriterLookup, WriterRead};
use culprit_protocol::CollectionBudget;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

fn writer_selection(request: &CollectionRequest) -> Result<&PageWaitWriterFocus> {
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)),
        input: Some(SnapshotInput::Target(target)),
    } = &request.selection
    else {
        return Err(invalid());
    };
    let crate::facts::EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(focus)) = target.as_ref() else {
        return Err(invalid());
    };
    Ok(focus)
}

pub fn writer_request(request: &CollectionRequest) -> Result<WriterLookup> {
    request.validate()?;
    request.subject.require_database()?;
    writer_selection(request)?.lookup()
}

pub fn writer_wire_size(row: &NativeWriterObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

fn bind_writer_observation(
    row: NativeWriterObservation,
    context: &culprit_protocol::NativeReadContext,
    focus: &PageWaitWriterFocus,
    budget: &CollectionBudget,
) -> Result<PageWaitWriterObservation> {
    let observation = row.map_requests(bind_activity_point);
    if !focus.accepts_observation(context, &observation) {
        return Err(invalid());
    }
    let limit = culprit_mssql::request_work::page_waits::budget::writer_record_limit(budget);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())?;
    Ok(observation)
}

fn bind_writer_read(read: WriterRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = writer_selection(request)?;
    let coverage = read.coverage();
    let WriterRead { context, observation } = read;
    let observation = bind_writer_observation(observation, &context, focus, &request.budget)?;
    let record = TelemetryRecord::Operational(Observation::engine_sample(
        crate::source_id::PAGE_WAIT_TARGETS,
        observation.key()?,
        MssqlFact::PageWaitWriters(Box::new(observation)).into(),
    ));
    let scope = MssqlFact::PageWaitWritersScope {
        focus: Box::new(focus.clone()),
        database_writable: context.database_writable,
    };
    let description =
        super::operational_capture::scoped_snapshot(context, MssqlDataset::PageWaitWriters, coverage, scope);
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_writer_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = WriterRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<WriterRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_writer_read), request)
}
