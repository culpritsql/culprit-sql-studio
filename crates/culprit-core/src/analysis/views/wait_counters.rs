//! Match wait counters to the scope they were read with, or to the current scan's namespace.
use crate::{SnapshotDraft as Snapshot, engines, telemetry::WaitCounterSnapshot};
use culprit_model::{EngineId, Error, Result, locate_error, t};
use culprit_protocol::{ObservationReadContext, reports::wait_counter_report::WaitCounterReport};

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<WaitCounterReport>> {
    let Some(read) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.wait_counters.as_deref()) else {
        return Ok(None);
    };
    // Counters with a scope of their own stay the history of what they were read from. A later scan of a database can't
    // claim them.
    if let Some(scope) = &read.scope {
        return explain(read, scope.engine()).map(Some);
    }
    let comparison = read
        .context
        .as_ref()
        .and_then(ObservationReadContext::native)
        .map(|context| snapshot.compare_target_namespace(&context.target));
    let unknown = comparison.map_or(Some(false), |comparison| comparison.unknown_unless_refused());
    let unknown = unknown.ok_or_else(|| locate_error!(invalid()))?;
    let mut report = explain(read, snapshot.server.engine.clone())?;
    if unknown {
        report.limitations.push(t!("view.observations.limit.namespace"));
    }
    Ok(Some(report))
}

/// The engine that recorded the counters, if the read says so.
pub(crate) fn recorded_owner(read: &WaitCounterSnapshot) -> Option<EngineId> {
    let of_context = || Some(read.context.as_ref()?.native()?.target.engine());
    read.scope.as_ref().map(|scope| scope.engine()).or_else(of_context)
}

pub fn explain(read: &WaitCounterSnapshot, engine: EngineId) -> Result<WaitCounterReport> {
    let counters = crate::telemetry::checked_wait_counters(read, &engine).ok_or_else(|| locate_error!(invalid()))?;
    let limitations = read.scope.iter().flat_map(|scope| engines::wait_counters::limitations(scope));
    culprit_checks::views::wait_counters::explain(counters, limitations)
}

fn invalid() -> Error {
    Error::invalid(t!("view.wait_counters.invalid"))
}

#[cfg(test)]
mod tests;
