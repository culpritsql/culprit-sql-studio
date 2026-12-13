//! Authenticate the parent selection before a native blocking lookup and bind the returned participant closure to that parent.

use crate::telemetry::CapturedActivity;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::activity::blocking::{BlockingLookup, BlockingRead, SOURCE};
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

pub fn bind_blocking(read: BlockingRead, focus: &ActivityRequestFocus) -> Result<FrozenObservation> {
    let frame = read.frame;
    let result = ActivityBlockingFocusResult {
        focus: focus.clone(),
        binding: read.outcome.binding,
        membership: read.outcome.membership,
        request_end: read.request_end,
        closure: read.closure,
    };
    let description = CollectionDescription {
        target: frame.context.target.clone(),
        partition: frame.context.partition.clone(),
        source: SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::focused_blocking(frame.snapshot, Box::new(result), None),
    };
    if description.activity_read_context()? != frame.context {
        return Err(CollectionStop::InvalidPage.error());
    }
    let observations: Vec<_> = frame.rows.into_iter().map(super::bind_activity_point).collect();
    let rows =
        observations.iter().map(|row| ActivityFrameRow { observation: row, reference: None }).collect::<Vec<_>>();
    let evidence = ActivityFrameEvidence::new(&description, &rows, true)?;
    let Some((_, result)) = description.observation.focused_blocking_result() else {
        return Err(CollectionStop::InvalidPage.error());
    };
    if !evidence.accepts_focused_blocking(result) {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(FrozenObservation { description, records: observations.into_iter().map(TelemetryRecord::from).collect() })
}

pub fn blocking_request(request: &CollectionRequest) -> Result<BlockingLookup> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    blocking_lookup(focus)
}
pub fn bind_blocking_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = BlockingRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<BlockingRead, W>>> {
    let bound = BoundFrozenReader::new(
        reader,
        |frame, request| {
            let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
                return Err(CollectionStop::InvalidPage.error());
            };
            let observation = bind_blocking(frame, focus)?;
            if let Err(mismatch) = observation.description.matches_request(request) {
                return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
            }
            Ok(observation)
        },
        work,
    );
    FrozenSource::new(bound, request)
}
