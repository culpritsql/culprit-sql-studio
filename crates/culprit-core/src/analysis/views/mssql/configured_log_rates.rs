//! Configured rates retain separate native limits; no utilization, current limiter or query cause is inferred.
use culprit_model::{GenericSection, Result, message};
use culprit_mssql::configured_log_rates::explain_for_namespace;

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<GenericSection>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.configured_log_rates.as_deref())
    else {
        return Ok(None);
    };
    explain_for_namespace(read, snapshot.compare_target_namespace(&read.context.target), || {
        message!("view.observations.limit.namespace")
    })
    .map(Some)
}

#[cfg(test)]
mod tests;
