//! Page scenarios adapt their admitted fixture to the shared native capture owner.
use super::fixture::{Fixture, invalid};
pub(in crate::activity::page_targets::native_tests) use crate::test_support::compatible_read::{
    require_readable_source, require_successful_reads,
};
pub(super) use crate::test_support::owned_captures::{Captured, OwnedCaptures};
use culprit_model::Result;
mod dispatch_gate;
pub(super) use dispatch_gate::capture_at_gate_release;

impl OwnedCaptures {
    pub(super) fn new(fixture: &Fixture) -> Result<Self> {
        Self::from_pool(
            fixture.pool.as_ref().ok_or_else(|| invalid("owned fixture pool absent"))?.clone(),
            fixture.port,
        )
    }
}

pub(super) fn require_readable_capture(capture: &Captured) -> Result<()> {
    let metrics = capture.manifest.read_metrics.as_ref().ok_or_else(|| invalid("native source accounting absent"))?;
    // OwnedCaptures already authenticates canonical persisted rows, completion and confirmed shutdown. This
    // scenario additionally refuses swallowed source errors; a truthful limitation is not compatibility proof.
    require_successful_reads(metrics)?;
    require_readable_source(capture.source()?)
}
