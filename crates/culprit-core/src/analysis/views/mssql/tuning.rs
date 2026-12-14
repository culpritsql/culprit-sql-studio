//! Bind retained native tuning observations to the owner's pure tuning interpreter.
use crate::telemetry::{TuningFact, TuningObservation};
use culprit_model::{Result, coverage::SourceOutcome};
use culprit_mssql::workload_advice::tuning::report;
use culprit_mssql_portable::reports::tuning::TuningReport;

pub fn explain(observations: &[&TuningObservation], sources: &[SourceOutcome]) -> Result<TuningReport> {
    let rows = observations.iter().map(|row| {
        let TuningFact::Engine(fact) = &row.fact;
        Some((row.source.as_str(), fact.tuning_evidence()?))
    });
    report::explain(rows, sources)
}

#[cfg(test)]
mod tests;
