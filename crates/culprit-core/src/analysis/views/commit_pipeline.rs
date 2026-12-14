//! Bind the primary activity and each selected native family to the authenticated commit context.
use crate::{
    CommitPipelineFact, CommitPipelineReport,
    evidence::{NativeProjection, NativeRange},
    telemetry::*,
};
use culprit_checks::views::commit_pipeline::{Primary, render};
use culprit_evidence::original_projection::{activity::RecordedActivity, commit_pipeline::CommitEvidence};
use culprit_model::{
    engine_access::EngineAccess,
    error::{Error, Result},
    error_detail::CollectionStop,
};
use culprit_protocol::DiagnosticEvidenceRef;
mod facts;
mod increases;

type Inputs<'a> = CommitEvidence<'a, TelemetryRecord, crate::Observation, ReplicationObservation>;

pub fn explain_in(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    engine: EngineAccess,
) -> Result<CommitPipelineReport> {
    let inputs = Inputs::select(originals, primary)?;
    let activity = RecordedActivity::bind::<NativeRange>(inputs.primary(), TelemetryRecord::activity_observation)?;
    let frame = activity.frame()?;
    let primary = Primary::from_frame(&frame, primary)?;
    engine.require_owner(activity.source().target.engine())?;
    let owner = crate::native_spec(engine.resolved());
    let mut report = primary.report(|native| owner.wait_rules().commit_stage(native))?;
    facts::observe(&inputs, &frame, &mut report, engine.resolved())?;
    render(&mut report, CommitPipelineFact::describe);
    Ok(report)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
