//! Native progress is validated and worded after the provider's read owner finishes.
use culprit_core::{QueryProgress, telemetry::ActivityFrameEvidence};
use culprit_model::{
    EngineRefusal, OwnerVisitor, OwnerWalkError, Profile, ResolvedEngine, Roster,
    engine_access::EngineAccess,
    error::{Error, Result},
    t,
};
use culprit_portable_roster::PlanView;
use culprit_protocol::Session;
use std::collections::BTreeMap;

#[cfg(test)]
fn qualify_live(sessions: &mut [Session], frame: Option<&ActivityFrameEvidence<'_>>) {
    if let Some(frame) = frame {
        let engine = culprit_portable_roster::builtin_roster().resolve(&frame.source().target.engine()).unwrap();
        qualify_live_in(sessions, Some(frame), engine);
    } else {
        for session in sessions {
            session.progress_eligible = None;
        }
    }
}

/// Current acquired Activity metadata may refuse inspection; missing metadata supplies no new qualification.
/// Providers cannot inject this presentation decision, and displayed IDs never replace an exact native row.
pub(super) fn qualify_live_in(
    sessions: &mut [Session],
    frame: Option<&ActivityFrameEvidence<'_>>,
    engine: ResolvedEngine,
) {
    let profile = engine.spec();
    let displayed = sessions.iter().fold(BTreeMap::new(), |mut counts, row| {
        *counts.entry(row.id.clone()).or_insert(0usize) += 1;
        counts
    });
    for session in sessions {
        session.progress_eligible = frame.map(|frame| {
            session.activity_key.as_ref().and_then(|key| frame.row(key)).is_some_and(|row| {
                let row = row.observation;
                let native_session = &row.key.session;
                frame.has_session_generation_authority(native_session)
                    && !row.idle
                    && row.key.request.is_some()
                    && profile.live_session_id(&native_session.id, &native_session.generation) == session.id
                    && frame.session_rows(native_session).count() == 1
                    && displayed.get(&session.id) == Some(&1)
            })
        });
        if session.action_target.as_ref().is_some_and(|target| {
            frame.is_some_and(|frame| frame.session_generation_is_disqualified(&target.activity.session))
        }) {
            session.action_target = None;
        }
    }
}

#[cfg(test)]
fn present(progress: QueryProgress) -> Result<QueryProgress> {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&progress.engine)?;
    let session = progress.session.clone();
    present_in(progress, &session, engine, &roster)
}

pub(super) fn present_in(
    mut progress: QueryProgress,
    session: &str,
    engine: ResolvedEngine,
    roster: &Roster,
) -> Result<QueryProgress> {
    if progress.session != session
        || progress.estimate.as_ref().is_some_and(|estimate| !(0.0..=1.0).contains(&estimate.fraction()))
    {
        return Err(invalid());
    }
    // The reply, wire envelope and portable plan each consume one level of the owner walk.
    if progress
        .plan
        .as_ref()
        .is_some_and(|plan| plan.depth() > usize::from(culprit_model::engine_owners::MAX_OWNER_DEPTH - 3))
    {
        return Err(culprit_model::plan::too_deep());
    }
    validate_session_point(&progress)?;
    // Discard provider-supplied projections and walk the whole live reply, including a plan we may omit.
    progress.current_work_report = None;
    progress.page_server_reads_report = None;
    OwnerVisitor::walk(&progress, &mut |_| true).map_err(walk_error)?;

    let owner = EngineAccess::admitted(engine);
    owner.require_owner(&progress.engine)?;
    OwnerVisitor::walk(&(&progress.current_work, &progress.session_context), &mut |id| *id == engine.id())
        .map_err(walk_error)?;
    let plan_policy = admitted_plan_policy(&progress, roster)?;
    if plan_policy.is_none() && progress.plan.take().is_some() {
        progress.request_key = None;
        progress.nodes.clear();
    }
    if progress.session_context.is_some() {
        progress.request_key = None;
    }
    explain_current_work(&mut progress, engine.spec())?;
    explain_request_pages(&mut progress, engine)?;
    progress.summarize_nodes();
    if progress.running != Some(true) {
        progress.request_key = None;
        progress.plan = None;
    }
    if let (Some(plan), Some(policy)) = (&mut progress.plan, plan_policy) {
        let view = PlanView::open(plan, policy)?;
        #[cfg(test)]
        PLAN_PRESENTATIONS.with(|count| count.set(count.get() + 1));
        let projected = culprit_plans::view::present_progress_plan_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
        );
        plan.edit_portable(|plan| {
            plan.view = Some(projected);
            Ok(())
        })?;
    }
    Ok(progress)
}

#[cfg(test)]
thread_local! {
    pub(crate) static PLAN_PRESENTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn admitted_plan_policy(progress: &QueryProgress, roster: &Roster) -> Result<Option<culprit_model::PlanPolicy>> {
    let Some(plan) = &progress.plan else { return Ok(None) };
    require_plan_owner(plan)?;
    if plan.engine_id() != &progress.engine {
        return Ok(None);
    }
    let Ok(engine) = roster.resolve(&plan.engine) else { return Ok(None) };
    roster.admit_value(plan)?;
    Ok(Some(engine.plan_policy()))
}

pub(super) fn require_plan_owner(plan: &culprit_portable_roster::BuiltinPlan) -> Result<()> {
    OwnerVisitor::walk(plan, &mut |id| *id == plan.engine).map_err(walk_error)
}

fn walk_error(error: OwnerWalkError) -> Error {
    match error {
        OwnerWalkError::DepthLimit => EngineRefusal::DepthLimit.into(),
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            EngineRefusal::InvalidSource.into()
        }
    }
}

fn validate_session_point(progress: &QueryProgress) -> Result<()> {
    let Some(point) = &progress.session_context else { return Ok(()) };
    if !point.is_valid()
        || point.session != progress.session
        || progress.current_work.is_some()
        || progress.plan.is_some()
        || !progress.nodes.is_empty()
        || progress.estimate.is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

/// A page count has request scope only on the owning engine's running native request.
fn explain_request_pages(progress: &mut QueryProgress, engine: ResolvedEngine) -> Result<()> {
    if progress.running != Some(true) || progress.session_context.is_some() {
        progress.page_server_reads = None;
    } else if let Some(pages) = progress.page_server_reads.as_deref() {
        progress.page_server_reads_report =
            Some(Box::new(culprit_core::native_spec(engine).explain_request_pages(pages)?));
    }
    Ok(())
}

fn explain_current_work(progress: &mut QueryProgress, profile: &Profile) -> Result<()> {
    let Some(captured) = &progress.current_work else { return Ok(()) };
    let report = culprit_core::analysis::current_request_work::explain(captured, true)?;
    if report.entries.iter().any(|point| {
        let session = &point.actor.session;
        profile.live_session_id(&session.id, &session.generation) != progress.session
    }) {
        return Err(invalid());
    }
    progress.request_key = if progress.running == Some(true) {
        report.entries.first().and_then(|point| captured.context.request_key(&point.actor, &point.statement_identity))
    } else {
        None
    };
    progress.current_work_report = Some(Box::new(report));
    Ok(())
}

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(test)]
mod eligibility_tests;

#[cfg(test)]
mod tests;
