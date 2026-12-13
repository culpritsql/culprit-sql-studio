//! Match wait counters to their original pool authority or the current scan namespace.
use crate::{SnapshotDraft as Snapshot, telemetry::WaitCounterSnapshot};
use culprit_model::{
    EngineId, Error, Result, locate_error, t,
    time::{Comparison, ComparisonReason},
};
use culprit_protocol::{ObservationReadContext, reports::wait_counter_report::WaitCounterReport};

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<WaitCounterReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.wait_counters.as_deref()) else {
        return Ok(None);
    };
    // The original pool authority remains shared history. A later database scan cannot rebind it.
    if let Some(authority) = &read.pool_current {
        return explain(read, authority.before.pool.engine.clone()).map(Some);
    }
    let comparison = read
        .context
        .as_ref()
        .and_then(ObservationReadContext::native)
        .map(|context| snapshot.compare_target_namespace(&context.target));
    let unknown = match comparison {
        None | Some(Comparison::Compatible) => false,
        Some(Comparison::Incompatible(ComparisonReason::UnknownIdentity)) => true,
        _ => return Err(locate_error!(invalid())),
    };
    let mut report = explain(read, snapshot.server.engine.clone())?;
    if unknown {
        report.limitations.push(t!("view.observations.limit.namespace"));
    }
    Ok(Some(report))
}

pub fn explain(read: &WaitCounterSnapshot, engine: EngineId) -> Result<WaitCounterReport> {
    let counters = crate::telemetry::checked_wait_counters(read, &engine).ok_or_else(|| locate_error!(invalid()))?;
    let limitations = read.pool_current.iter().flat_map(|authority| authority.wait_limitations());
    culprit_checks::views::wait_counters::explain(counters, limitations)
}

fn invalid() -> Error {
    Error::invalid(t!("view.wait_counters.invalid"))
}

#[cfg(test)]
mod tests;
