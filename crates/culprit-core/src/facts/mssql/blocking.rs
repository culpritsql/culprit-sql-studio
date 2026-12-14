//! Authenticate the parent selection before a native blocking lookup and bind the returned participant closure to that parent.

use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::activity::blocking::{BlockingLookup, BlockingRead, SOURCE};

pub fn blocking_lookup(focus: &ActivityRequestFocus) -> Result<BlockingLookup> {
    BlockingLookup::from_focus(focus)
}

fn bind_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let result = read.receipt(focus.as_ref().clone());
    let frame = read.frame;
    crate::read_adapter::blocking_frame(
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
pub fn prepare_blocking_capture(request: &CollectionRequest) -> Result<FrozenBinding<BlockingRead>> {
    request.validate()?;
    Ok(FrozenBinding::new(request.clone(), bind_blocking))
}
