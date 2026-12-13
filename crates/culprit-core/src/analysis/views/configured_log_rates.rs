//! Configured rates retain separate native limits; no utilization, current limiter or query cause is inferred.
use culprit_model::time::{Comparison, ComparisonReason};
use culprit_model::{Result, locate_error, t};
use culprit_mssql::configured_log_rates::ConfiguredLogRateReport;
pub use culprit_mssql::configured_log_rates::explain;

/// An absent limit is reported as unavailable only when the original read recorded a problem.
pub fn source_unavailable(snapshot: &crate::SnapshotDraft) -> bool {
    snapshot.source_problem(&[culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE]).is_some()
}

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<ConfiguredLogRateReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.configured_log_rates.as_deref())
    else {
        return Ok(None);
    };
    match snapshot.compare_target_namespace(&read.context.target) {
        Comparison::Compatible => explain(read, true).map(Some),
        Comparison::Incompatible(ComparisonReason::UnknownIdentity) => explain(read, true).map(|mut report| {
            report.limitations.push(t!("view.observations.limit.namespace"));
            Some(report)
        }),
        _ => Err(locate_error!(invalid())),
    }
}

fn invalid() -> culprit_model::error::Error {
    culprit_model::error::Error::invalid(t!("view.configured_log_rates.invalid"))
}

#[cfg(test)]
mod tests;
