//! Authenticate the parent selection before a native blocking lookup and bind the returned participant closure to that parent.

use super::capture_binding::CaptureBinding;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::{error::Result, error_detail::CollectionStop};
use culprit_mssql::activity::blocking::{BlockingLookup, BlockingRead, SOURCE};
use culprit_mssql::activity::reads::held::telemetry::participants::BlockingRequest;
use culprit_protocol::activity::AskedChain;

fn blocking_lookup(focus: &ActivityRequestFocus, chain: &AskedChain) -> Result<BlockingLookup> {
    BlockingLookup::from_focus(focus, chain)
}

fn bind_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus), chain } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let result = read.receipt(focus.as_ref().clone(), chain);
    let frame = read.frame;
    culprit_core::adapter_capture::blocking_frame(
        request,
        frame.context,
        culprit_mssql::ID,
        SOURCE,
        SourceObservation::focused_blocking(frame.snapshot, Box::new(result), None),
        frame.rows.into_iter().map(super::bind_activity_point),
    )
}

impl CaptureBinding for BlockingRequest {
    type Frame = BlockingRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let CollectionSelection::Activity { focus: Some(focus), chain } = &request.selection else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if !focus.was_seen_in(&request.subject) {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self { lookup: blocking_lookup(focus, chain)?, profile: None })
    }

    fn bind(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        bind_blocking(read, request)
    }
}
