//! Configured rates retain separate native limits; no utilization, current limiter or query cause is inferred.
use culprit_model::{Result, t};
use culprit_mssql::configured_log_rates::{ConfiguredLogRateReport, explain_for_namespace};

/// An absent limit is reported as unavailable only when the original read recorded a problem.
pub fn source_unavailable(snapshot: &crate::SnapshotDraft) -> bool {
    snapshot.source_problem(&[culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE]).is_some()
}

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<ConfiguredLogRateReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.configured_log_rates.as_deref())
    else {
        return Ok(None);
    };
    explain_for_namespace(read, snapshot.compare_target_namespace(&read.context.target), || {
        t!("view.observations.limit.namespace")
    })
    .map(Some)
}

#[cfg(test)]
mod tests;
