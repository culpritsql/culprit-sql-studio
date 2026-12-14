//! Authenticate the parent selection before a native blocking lookup and bind the returned participant closure to that parent.

use crate::telemetry::CapturedActivity;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::blocking::{BlockingLookup, BlockingRead, SOURCE};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_protocol::ActivityWaitOwner;

pub fn blocking_lookup(focus: &ActivityRequestFocus) -> Result<BlockingLookup> {
    culprit_mssql::activity::blocking::validate_blocking_focus(
        focus.is_blocking_focus(),
        &focus.source,
        &focus.target,
        focus.original.has_session_generation_authority_for_engine(&focus.target.engine()),
        focus.database_writable,
        &focus.partition,
    )?;
    let owners = focus.original.wait.iter().flat_map(|wait| &wait.owners).filter_map(ActivityWaitOwner::session);
    Ok(BlockingLookup {
        origin: focus.request_origin().into_owned(),
        epoch: focus.epoch.clone(),
        query_hash: focus.original.query_hash.clone(),
        owner_sessions: owners.collect(),
    })
}

fn bind_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let result = read.receipt(focus.as_ref().clone());
    let frame = read.frame;
    FrozenObservation::blocking(
        request,
        frame.context,
        culprit_mssql::ID,
        SOURCE,
        SourceObservation::focused_blocking(frame.snapshot, Box::new(result), None),
        frame.rows.into_iter().map(super::bind_activity_point),
    )
}

pub fn blocking_request(request: &CollectionRequest) -> Result<BlockingLookup> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    blocking_lookup(focus)
}
pub fn bind_blocking_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = BlockingRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<BlockingRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_blocking), request)
}
