//! Interpret commit evidence only after the caller validates the original receipts and native rows.
use culprit_model::{
    ActivityScopeBasis, Error, ErrorCode, Result,
    coverage::{SourceState, StateSourceCoverage},
    locate_error, t,
};
use culprit_protocol::reports::commit_pipeline::{
    CommitPipelineContextBinding, CommitPipelineCoverage, CommitPipelineReport, CommitPipelineStage,
    MAX_COMMIT_PIPELINE_FACTS,
};
use culprit_protocol::{
    ActivityWaitClass, DiagnosticEvidenceRef, NativeRecordIdentity,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, ActivitySession},
};
use culprit_protocol::{CollectionStop, CollectionTarget, DiagnosticCaptureRef, NativeReadContext, SourcePartition};

mod incident;
pub use incident::incident;
mod intervals;
mod samples;
mod words;
pub use intervals::CounterFrames;
pub use samples::OperationalSample;
pub use words::{FactSummary, render};

/// Determine whether the wait belongs to this view before opening any optional
/// context. The frame must independently authorize it before publication.
pub fn stage<S, L>(
    actor: &ActivityPoint<S, L>,
    classify: impl FnOnce(&str) -> Option<CommitPipelineStage>,
) -> Option<CommitPipelineStage> {
    let wait = actor.wait.as_ref()?;
    wait.native_type.as_deref().and_then(classify).or_else(|| {
        (wait.class == Some(ActivityWaitClass::LogRateGovernance))
            .then_some(CommitPipelineStage::RateGovernance { component: None })
    })
}

/// Scope and generation claims come from the complete native frame, never from a single row.
pub struct Primary<'a, Session, Lock, Source> {
    primary: &'a DiagnosticEvidenceRef,
    frame: &'a ActivityFrameEvidence<'a, ActivityPoint<Session, Lock>, Source>,
    actor: &'a ActivityPoint<Session, Lock>,
}

impl<'a, Session: ActivitySession, Lock: ActivityLock, Source> Primary<'a, Session, Lock, Source> {
    /// Resolve the exact receipt first. A partial read can identify an actor,
    /// but cannot authorize a stage from that actor's wait.
    pub fn from_frame(
        frame: &'a ActivityFrameEvidence<'a, ActivityPoint<Session, Lock>, Source>,
        primary: &'a DiagnosticEvidenceRef,
    ) -> Result<Self> {
        let NativeRecordIdentity::Activity(key) = &primary.native_key else {
            return Err(locate_error!(invalid()));
        };
        let row =
            frame.row(key).filter(|row| row.reference == Some(primary)).ok_or_else(|| locate_error!(invalid()))?;
        Ok(Self { primary, frame, actor: row.observation })
    }

    pub fn report<Fact>(
        self,
        classify: impl FnOnce(&str) -> Option<CommitPipelineStage>,
    ) -> Result<CommitPipelineReport<Fact>> {
        let Self { primary, frame, actor } = self;
        let native = frame.native();
        let native_wait = actor.wait.as_ref().and_then(|wait| wait.native_type.clone());
        let qualified = frame.read_complete()
            && frame.is_qualified()
            && frame.context().has_qualified_local_owner()
            && frame.has_session_generation_authority(&actor.key.session)
            && actor.key.request.is_some()
            && actor.statement_identity.is_some()
            && !actor.idle
            && !matches!(actor.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference)
            && supports_a_stage(&native.coverage);
        let stage = qualified.then(|| stage(actor, classify)).flatten();
        Ok(CommitPipelineReport {
            original: primary.clone(),
            context: frame.context().clone(),
            observed_at: native.at.clone(),
            source_state: native.coverage.state,
            read_complete: frame.read_complete(),
            native_rows: native.native_rows,
            observed_rows: u32::try_from(frame.index().by_key().len()).map_err(|_| locate_error!(invalid()))?,
            actor: actor.key.clone(),
            statement: actor.statement_identity.clone(),
            native_wait,
            wait_ms: actor.wait.as_ref().and_then(|wait| wait.elapsed_ms.clone()),
            stage,
            inputs: vec![],
            facts: vec![],
            increases: vec![],
            intervals: vec![],
            interval_gaps: vec![],
            context_summaries: vec![],
            examined_rows: 0,
            facts_limited: false,
            title: t!("view.commit_pipeline.title"),
            summary: words::summary(stage, qualified),
            mechanism: None,
            investigation: words::investigation(stage),
            verify: culprit_model::message!("view.commit_pipeline.verify").into(),
            limitations: vec![],
        })
    }
}

/// A read the server refused in part leaves rows that say nothing about where the commit waits.
fn supports_a_stage(coverage: &StateSourceCoverage) -> bool {
    matches!(coverage.state, SourceState::Collected | SourceState::Partial)
        && coverage.error_code != Some(ErrorCode::PermissionDenied)
}

/// One source snapshot retains capture scope even when no points survive or its native owner has changed.
pub struct Capture<'a> {
    pub original: &'a DiagnosticCaptureRef,
    pub source: &'a str,
    pub target: &'a CollectionTarget,
    pub context: Option<NativeReadContext>,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
    pub sources: &'a [StateSourceCoverage],
    pub read_complete: bool,
}

impl Capture<'_> {
    pub fn record_coverage(&self, report: &mut CommitPipelineReport<impl Sized>) {
        let binding = self
            .context
            .as_ref()
            .map(|context| context_binding(context, &report.context))
            .unwrap_or(CommitPipelineContextBinding::Unqualified);
        if report.inputs.len() < MAX_COMMIT_PIPELINE_FACTS {
            report.inputs.push(CommitPipelineCoverage {
                original: self.original.clone(),
                context: self.context.clone().filter(|_| {
                    matches!(
                        binding,
                        CommitPipelineContextBinding::SameNativeOwner | CommitPipelineContextBinding::SharedNativeOwner
                    )
                }),
                binding,
                sources: self.sources.to_vec(),
                read_complete: self.read_complete,
            });
        } else {
            report.facts_limited = true;
        }
    }
    pub fn admitted_context(&self, primary: &NativeReadContext) -> Option<&NativeReadContext> {
        self.context.as_ref().filter(|context| compatible_owner(context, primary))
    }
}

pub fn examine(report: &mut CommitPipelineReport<impl Sized>, target: &CollectionTarget, rows: usize) -> Result<bool> {
    if !relevant_target(target, &report.context) {
        return Ok(false);
    }
    report.examined_rows = report
        .examined_rows
        .checked_add(u32::try_from(rows).map_err(|_| locate_error!(invalid()))?)
        .ok_or_else(|| locate_error!(invalid()))?;
    Ok(true)
}

pub fn record_increases(
    report: &mut CommitPipelineReport<impl Sized>,
    increases: impl IntoIterator<Item = culprit_protocol::reports::commit_pipeline::CommitPipelineIncrease>,
) {
    for increase in increases {
        if report.increases.len() == MAX_COMMIT_PIPELINE_FACTS {
            report.facts_limited = true;
            break;
        }
        report.increases.push(increase);
    }
}

pub fn admit<Fact>(report: &mut CommitPipelineReport<Fact>, fact: Fact) {
    if report.facts.len() < MAX_COMMIT_PIPELINE_FACTS {
        report.facts.push(fact);
    } else {
        report.facts_limited = true;
    }
}

fn context_binding(context: &NativeReadContext, primary: &NativeReadContext) -> CommitPipelineContextBinding {
    if !context.has_qualified_local_owner() || !primary.has_qualified_local_owner() {
        return CommitPipelineContextBinding::Unqualified;
    }
    if context.partition != primary.partition {
        return CommitPipelineContextBinding::Foreign;
    }
    match (&context.target, &primary.target) {
        (CollectionTarget::Database(_), CollectionTarget::Database(_)) if context.target == primary.target => {
            CommitPipelineContextBinding::SameNativeOwner
        }
        (CollectionTarget::Shared(owner), _) if matches!(&primary.partition,SourcePartition::InstanceLocal {member:Some(member),..} if member==owner) => {
            CommitPipelineContextBinding::SharedNativeOwner
        }
        _ => CommitPipelineContextBinding::Foreign,
    }
}
// Eligibility for this interpretation is a declared data resource, not native owner/generation admission.
// A same-target capture with a replaced or missing acquisition owner must still reach endpoint selection.
fn relevant_target(target: &CollectionTarget, primary: &NativeReadContext) -> bool {
    target == &primary.target
        || matches!((target, &primary.partition),
            (CollectionTarget::Shared(resource), SourcePartition::InstanceLocal { member: Some(member), .. })
                if resource == member)
}

fn compatible_owner(context: &NativeReadContext, primary: &NativeReadContext) -> bool {
    matches!(
        context_binding(context, primary),
        CommitPipelineContextBinding::SameNativeOwner | CommitPipelineContextBinding::SharedNativeOwner
    )
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_denied_or_empty_read_supports_no_commit_stage() {
        let partial = |error_code| StateSourceCoverage {
            error_code,
            ..StateSourceCoverage::observed("fixture-activity".into(), 1, false)
        };
        for (coverage, supports) in [
            (StateSourceCoverage::collected("fixture-activity".into(), 1), true),
            (partial(None), true),
            (partial(Some(ErrorCode::Timeout)), true),
            (partial(Some(ErrorCode::PermissionDenied)), false),
            (StateSourceCoverage::collected("fixture-activity".into(), 0), false),
            (StateSourceCoverage::unavailable("fixture-activity".into(), ErrorCode::Timeout, None), false),
        ] {
            assert_eq!(supports_a_stage(&coverage), supports, "{coverage:?}");
        }
    }
}
