//! Find the request that waits for unread output, with the selected engine's wait semantics.
use super::NativeLockResource;
use crate::telemetry::ActivityFrameEvidence;
use culprit_model::{Result, error_detail::CollectionStop};
use culprit_protocol::blocking::output;

pub type OutputBlockingDependency = output::OutputBlockingDependency<NativeLockResource>;
pub type OutputBlockingCase = output::OutputBlockingCase<NativeLockResource>;
pub type OutputBlockingEvidence = output::OutputBlockingEvidence<NativeLockResource>;

pub fn output_blocking(frame: &ActivityFrameEvidence<'_>) -> Result<OutputBlockingEvidence> {
    output_blocking_for_owner(frame, frame.source().target.engine())
}

pub fn output_blocking_in(
    frame: &ActivityFrameEvidence<'_>,
    engine: culprit_model::Engine,
) -> Result<OutputBlockingEvidence> {
    let id = engine.id();
    if id != frame.source().target.engine() {
        return Err(invalid_output());
    }
    output_blocking_for_owner(frame, id)
}

fn output_blocking_for_owner(
    frame: &ActivityFrameEvidence<'_>,
    id: culprit_model::EngineId,
) -> Result<OutputBlockingEvidence> {
    let result = frame.source().activity_blocking_result().ok_or_else(invalid_output)?;
    let rules = crate::own_policies(&id).wait_rules;
    culprit_checks::blocking::output_blocking(&frame.blocking_frame(), &result.focus.original.key, rules)
}

fn invalid_output() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
