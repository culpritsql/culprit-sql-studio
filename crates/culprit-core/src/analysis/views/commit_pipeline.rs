//! Bind the primary activity and each selected native family to the authenticated commit context.
use crate::{
    CommitPipelineFact, CommitPipelineReport,
    evidence::{NativeProjection, NativeRange},
    telemetry::*,
};
use culprit_checks::views::commit_pipeline::{self, Primary, render};
use culprit_evidence::original_projection::{activity::RecordedActivity, commit_pipeline::CommitEvidence};
use culprit_model::{
    engine_access::EngineAccess,
    error::{Error, Result},
    error_detail::CollectionStop,
};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    derived_diagnosis::explanation::IncidentExplanation, reports::commit_pipeline::CommitPipelineIncrease,
};
mod facts;

pub(crate) trait CommitLogIncreases<'a> {
    fn observe_capture(
        &mut self,
        original: &'a DiagnosticCaptureRef,
        context: &NativeReadContext,
        read_complete: bool,
        projection: &'a NativeProjection<'a>,
        points: &'a [(DiagnosticEvidenceRef, &'a crate::Observation)],
    ) -> Result<()>;

    fn finish(self: Box<Self>, activity: &ActivityFrameEvidence<'_>) -> Result<Vec<CommitPipelineIncrease>>;
}

type Inputs<'a> = CommitEvidence<'a, TelemetryRecord, crate::Observation, ReplicationObservation>;

pub fn explain_in(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    engine: EngineAccess,
) -> Result<CommitPipelineReport> {
    with_report(originals, primary, engine, |report, _| Ok(report))
}

pub(crate) fn incident_in(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    actor: &ActivityObservation,
    owner: culprit_model::ResolvedEngine,
) -> Result<Option<IncidentExplanation<crate::DerivedIncidentQuery>>> {
    let rules = crate::native_spec(owner).wait_rules();
    if commit_pipeline::stage(actor, |native| rules.commit_stage(native)).is_none() {
        return Ok(None);
    }
    with_report(originals, primary, EngineAccess::admitted(owner), commit_pipeline::incident).map(Some)
}

/// Keep the authenticated frame alive while projecting either the report or its
/// incident. Neither path may reselect a producer from a different capture.
fn with_report<T>(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    engine: EngineAccess,
    project: impl FnOnce(CommitPipelineReport, &ActivityFrameEvidence<'_>) -> Result<T>,
) -> Result<T> {
    let inputs = Inputs::select(originals, primary)?;
    let activity = RecordedActivity::bind::<NativeRange>(inputs.primary(), TelemetryRecord::activity_observation)?;
    let frame = activity.frame()?;
    let primary = Primary::from_frame(&frame, primary)?;
    engine.require_owner(activity.source().target.engine())?;
    let owner = crate::native_spec(engine.resolved());
    let mut report = primary.report(|native| owner.wait_rules().commit_stage(native))?;
    facts::observe(&inputs, &frame, &mut report, engine.resolved())?;
    render(&mut report, CommitPipelineFact::describe);
    project(report, &frame)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
