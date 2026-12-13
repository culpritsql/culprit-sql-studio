//! Bind the selected original to the PostgreSQL closure and authenticate the full published frame.

use crate::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::backend_activity::{BLOCKING_SOURCE as SOURCE, BlockingRead};
pub fn bind_postgres_blocking(read: BlockingRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let CollectionSelection::Activity { focus: Some(focus) } = &request.selection else {
        return Err(CollectionStop::InvalidPage.error());
    };
    let frame = read.frame;
    let result = ActivityBlockingFocusResult {
        focus: focus.as_ref().clone(),
        binding: read.outcome.binding,
        membership: read.outcome.membership,
        request_end: read.request_end,
        closure: read.closure,
    };
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: crate::facts::postgres::focused_blocking_with_maintenance_progress(
            frame.snapshot,
            Box::new(result),
            read.maintenance,
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    let observations =
        frame.rows.into_iter().map(crate::telemetry::family_activity::bind_locked_point).collect::<Vec<_>>();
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
