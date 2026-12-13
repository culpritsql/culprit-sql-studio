//! Bind task-space observations to the owner's pure interpreter.
use crate::telemetry::TaskSpaceObservation;
use culprit_model::Result;
use culprit_model::coverage::SourceOutcome;
use culprit_mssql::request_work::task_space::report as owner;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;

pub fn explain(
    observations: &[&TaskSpaceObservation],
    source: Option<&SourceOutcome>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<TaskSpaceReport> {
    owner::explain(observations, source, engine.grammar())
}

#[cfg(test)]
mod tests;
