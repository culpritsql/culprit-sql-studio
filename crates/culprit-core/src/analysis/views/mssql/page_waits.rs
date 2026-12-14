//! Bind page-wait observations and original Activity receipts to the owner's pure page-wait interpreter.
use crate::{PageWaitActivityEvidence, telemetry::PageWaitObservation};
use culprit_model::{Result, coverage::SourceOutcome, engine_access::EngineAccess};
use culprit_mssql::request_work::page_waits::report::{PageWaitReport, activity::PageActivity, explain_observations};

/// Native scans and authenticated readback call the same pure explanation over their original bounded rows.
/// Source availability is independent from the ability to retrieve those rows, including an empty population.
pub fn explain(
    observations: &[&PageWaitObservation],
    source: Option<&SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'_>>,
    engine: EngineAccess,
) -> Result<PageWaitReport> {
    explain_with_admission(observations, source, activity, || Ok(engine))
}

/// Validate the native relationship even for an empty task list. Roster availability
/// must not change whether an original Activity frame belongs to the page capture.
pub(crate) fn explain_with_admission(
    observations: &[&PageWaitObservation],
    source: Option<&SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'_>>,
    admit_engine: impl FnOnce() -> Result<EngineAccess>,
) -> Result<PageWaitReport> {
    let verified =
        activity.map(|evidence| evidence.admit(observations).map(|lookup| (lookup, evidence.frame()))).transpose()?;
    let engine = admit_engine()?;
    let activity = if let Some((lookup, frame)) = verified {
        engine.require_owner(frame.source().target.engine())?;
        Some(PageActivity { lookup, frame, grammar: engine.grammar() })
    } else {
        None
    };
    explain_observations(observations, source, activity)
}

#[cfg(test)]
pub(crate) mod tests;
