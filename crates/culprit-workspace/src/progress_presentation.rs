//! Native progress is validated and worded after the provider's read owner finishes.
use culprit_core::{QueryProgress, telemetry::ActivityFrameEvidence};
use culprit_model::{ResolvedEngine, Roster, error::Result};
use culprit_protocol::Session;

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

pub(super) fn qualify_live_in(
    sessions: &mut [Session],
    frame: Option<&ActivityFrameEvidence<'_>>,
    engine: ResolvedEngine,
) {
    culprit_protocol::activity::qualify_live_in(sessions, frame, engine);
}

#[cfg(test)]
fn present(progress: QueryProgress) -> Result<QueryProgress> {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&progress.engine)?;
    let session = progress.session.clone();
    present_in(progress, &session, engine, &roster)
}

pub(super) fn present_in(
    progress: QueryProgress,
    session: &str,
    engine: ResolvedEngine,
    roster: &Roster,
) -> Result<QueryProgress> {
    culprit_core::actual::present_query_progress_with(progress, session, engine, roster, || {
        #[cfg(test)]
        PLAN_PRESENTATIONS.with(|count| count.set(count.get() + 1));
    })
}

#[cfg(test)]
thread_local! {
    pub(crate) static PLAN_PRESENTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn require_plan_owner(plan: &culprit_portable_roster::BuiltinPlan) -> Result<()> {
    culprit_core::actual::require_plan_owner(plan)
}

#[cfg(test)]
mod eligibility_tests;

#[cfg(test)]
mod tests;
