//! Bind page-wait observations and original Activity receipts to the owner's pure page-wait interpreter.
use crate::{PageWaitActivityEvidence, telemetry::PageWaitObservation};
use culprit_model::{Result, coverage::SourceOutcome};
use culprit_mssql::request_work::page_waits::focus::PageActivityFrame;
use culprit_mssql::request_work::page_waits::report::{PageWaitReport, activity::PageActivity, explain_observations};

/// Native scans and authenticated readback call the same pure explanation over their original bounded rows.
/// Source availability is independent from the ability to retrieve those rows, including an empty population.
pub fn explain(
    observations: &[&PageWaitObservation],
    source: Option<&SourceOutcome>,
    activity: Option<PageWaitActivityEvidence<'_>>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<PageWaitReport> {
    let activity = if let Some(evidence) = activity {
        engine.require_owner(evidence.frame().source().target.engine())?;
        Some(PageActivity {
            lookup: evidence.admit(observations)?,
            frame: evidence.frame().page_activity(),
            grammar: engine.grammar(),
        })
    } else {
        None
    };
    explain_observations(observations, source, activity)
}

#[cfg(test)]
pub(crate) mod tests;
