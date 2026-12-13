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
    ActivitySnapshotDescription, ActivityWaitClass, DiagnosticEvidenceRef, activity::ActivityPoint,
};
use culprit_protocol::{CollectionStop, CollectionTarget, DiagnosticCaptureRef, NativeReadContext, SourcePartition};

mod intervals;
mod samples;
mod words;
pub use intervals::CounterFrames;
pub use samples::OperationalSample;
pub use words::{FactSummary, render};

/// Scope and generation claims come from the complete native frame, never from a single row.
pub struct Primary<'a, Session, Lock> {
    pub primary: &'a DiagnosticEvidenceRef,
    pub native: &'a ActivitySnapshotDescription,
    pub actor: &'a ActivityPoint<Session, Lock>,
    pub context: NativeReadContext,
    pub read_complete: bool,
    pub frame_qualified: bool,
    pub session_qualified: bool,
    pub observed_rows: usize,
}

impl<Session, Lock> Primary<'_, Session, Lock> {
    pub fn report<Fact>(
        self,
        classify: impl FnOnce(&str) -> Option<CommitPipelineStage>,
    ) -> Result<CommitPipelineReport<Fact>> {
        let actor = self.actor;
        let native_wait = actor.wait.as_ref().and_then(|wait| wait.native_type.clone());
        let qualified = self.read_complete
            && self.frame_qualified
            && self.context.has_qualified_local_owner()
            && self.session_qualified
            && actor.key.request.is_some()
            && actor.statement_identity.is_some()
            && !actor.idle
            && !matches!(actor.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference)
            && matches!(self.native.coverage.state, SourceState::Collected | SourceState::Partial)
            && self.native.coverage.error_code != Some(ErrorCode::PermissionDenied);
        let stage = qualified
            .then(|| {
                native_wait.as_deref().and_then(classify).or_else(|| {
                    actor
                        .wait
                        .as_ref()
                        .filter(|wait| wait.class == Some(ActivityWaitClass::LogRateGovernance))
                        .map(|_| CommitPipelineStage::RateGovernance { component: None })
                })
            })
            .flatten();
        Ok(CommitPipelineReport {
            original: self.primary.clone(),
            context: self.context,
            observed_at: self.native.at.clone(),
            source_state: self.native.coverage.state,
            read_complete: self.read_complete,
            native_rows: self.native.native_rows,
            observed_rows: u32::try_from(self.observed_rows).map_err(|_| locate_error!(invalid()))?,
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
