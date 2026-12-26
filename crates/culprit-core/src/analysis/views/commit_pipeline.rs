//! Bind the primary activity and each selected native family to the authenticated commit context.
use crate::{
    CommitPipelineFact, CommitPipelineReport,
    evidence::{NativeProjection, NativeRange},
    telemetry::*,
};
use culprit_checks::views::commit_pipeline::{self, Primary, render};
use culprit_evidence::original_projection::{activity::RecordedActivity, commit_pipeline::CommitEvidence, usable};
use culprit_model::{
    engine_access::EngineAccess,
    error::{Error, Result},
    error_detail::CollectionStop,
};
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::explanation::IncidentExplanation};
mod facts;

type Inputs<'a> = CommitEvidence<'a, TelemetryRecord, crate::Observation, ReplicationObservation>;

struct CommitPolicy {
    engine: EngineAccess,
    waits: &'static culprit_protocol::wait_semantics::WaitRules,
    samples: &'static dyn crate::NativeCommitPipeline,
}

impl CommitPolicy {
    fn new(engine: EngineAccess) -> Self {
        let owner = engine.resolved();
        let waits = crate::own_policies(&owner.id()).wait_rules;
        Self { engine, waits, samples: crate::native_spec(owner).commit_pipeline() }
    }
}

pub fn explain_in(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    engine: EngineAccess,
) -> Result<CommitPipelineReport> {
    with_report(originals, primary, CommitPolicy::new(engine), |report, _| Ok(report))
}

/// What the log's captures say about an incident, and why some of them say nothing.
pub(crate) struct LogAnswer {
    /// `None` if the request didn't wait for the log.
    pub said: Option<IncidentExplanation>,
    pub refused: Vec<Error>,
}

/// These are all captures of the database around that time, also those that no incident refers to. One that can't be used
/// says nothing, and the others say what they would say without it.
pub(crate) fn incident_in(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    actor: &ActivityObservation,
    owner: culprit_model::Engine,
) -> Result<LogAnswer> {
    let policy = || CommitPolicy::new(EngineAccess::admitted(owner));
    if commit_pipeline::stage(actor, |native| policy().waits.commit_stage(native)).is_none() {
        return Ok(LogAnswer { said: None, refused: Vec::new() });
    }
    let read =
        |originals: &[&NativeProjection<'_>]| with_report(originals, primary, policy(), commit_pipeline::incident);
    if let Ok(said) = usable(read(originals))? {
        return Ok(LogAnswer { said: Some(said), refused: Vec::new() });
    }
    // Each one is read alone with the poll, so that a broken one is found whatever is wrong with it.
    let (mut whole, others): (Vec<_>, Vec<_>) =
        originals.iter().copied().partition(|original| primary.belongs_to(original.original()));
    let mut refused = Vec::new();
    let poll = whole.clone();
    for other in others {
        match usable(read(&[poll.as_slice(), &[other]].concat()))? {
            Ok(_) => whole.push(other),
            Err(reason) => refused.push(reason),
        }
    }
    Ok(LogAnswer { said: Some(read(&whole)?), refused })
}

/// Keep the authenticated frame alive while projecting either the report or its
/// incident. Neither path may reselect a producer from a different capture.
fn with_report<T>(
    originals: &[&NativeProjection<'_>],
    primary: &DiagnosticEvidenceRef,
    policy: CommitPolicy,
    project: impl FnOnce(CommitPipelineReport, &ActivityFrameEvidence<'_>) -> Result<T>,
) -> Result<T> {
    let inputs = Inputs::select(originals, primary)?;
    let activity = RecordedActivity::bind::<NativeRange>(inputs.primary(), TelemetryRecord::activity_observation)?;
    let frame = activity.frame()?;
    let primary = Primary::from_frame(&frame, primary)?;
    policy.engine.require_owner(activity.source().target.engine())?;
    let mut report = primary.report(|native| policy.waits.commit_stage(native))?;
    facts::observe(&inputs, &frame, &mut report, &policy)?;
    render(&mut report, CommitPipelineFact::describe);
    project(report, &frame)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
