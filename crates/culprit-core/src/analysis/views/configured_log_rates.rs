//! Configured rates retain separate native limits; no utilization, current limiter or query cause is inferred.
use crate::{Comparison, ComparisonReason, ConfiguredLogRateReport, telemetry::ConfiguredLogRateRead};
use culprit_model::{Result, locate_error, t};

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<ConfiguredLogRateReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.configured_log_rates.as_deref())
    else {
        return Ok(None);
    };
    match read.context.target.snapshot_namespace_comparison(snapshot) {
        Comparison::Compatible => explain(read, true).map(Some),
        Comparison::Incompatible(ComparisonReason::UnknownIdentity) => explain(read, true).map(|mut report| {
            report.limitations.push(t!("view.observations.limit.namespace"));
            Some(report)
        }),
        _ => Err(locate_error!(invalid())),
    }
}

pub fn explain(read: &ConfiguredLogRateRead, read_complete: bool) -> Result<ConfiguredLogRateReport> {
    if !read.is_valid_read(read_complete) {
        return Err(locate_error!(invalid()));
    }
    let point = read.observation.as_deref();
    let rendered = culprit_mssql::configured_log_rates::explain(
        point.map(|point| culprit_mssql::configured_log_rates::PointReading {
            workload_group: point.workload_group_bytes_per_second.as_deref(),
            resource_pool: point.resource_pool_bytes_per_second.as_deref(),
            instance: point.instance_bytes_per_second.as_deref(),
            workload_group_known: point.workload_group_id.is_some(),
            clock_known: point.observed_at.is_some(),
        }),
        read.source.records,
        read.source.state,
        read_complete,
        read.context.has_qualified_local_owner(),
    );
    Ok(ConfiguredLogRateReport {
        context: read.context.clone(),
        source_state: read.source.state,
        source_reason: rendered.source_reason,
        read_complete,
        native_rows: read.source.records,
        observed_rows: point.is_some() as u32,
        observed_at: point.and_then(|point| point.observed_at.clone()),
        workload_group_id: point.and_then(|point| point.workload_group_id.clone()),
        title: rendered.title,
        summary: rendered.summary,
        limitations: rendered.limitations,
        entries: rendered.entries,
    })
}

fn invalid() -> crate::Error {
    crate::Error::invalid(t!("view.configured_log_rates.invalid"))
}

#[cfg(test)]
mod tests;
