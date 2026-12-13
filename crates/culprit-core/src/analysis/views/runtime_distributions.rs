//! Select typed runtime distributions from original observation envelopes.
use culprit_model::{Result, coverage::SourceOutcome};
use culprit_mysql_knowledge::runtime_distribution_report::{self, RecordedDistribution};
use culprit_mysql_portable::reports::RuntimeDistributionReport;

pub fn explain(observations: &[&crate::Observation], sources: &[SourceOutcome]) -> Result<RuntimeDistributionReport> {
    let distributions = observations.iter().map(|row| {
        let crate::ObservationBody::RuntimeDistribution(point) = &row.body else { return None };
        Some(RecordedDistribution { sample: row.observed_sample(), scope: row.scope, point })
    });
    runtime_distribution_report::explain(distributions, sources)
}

#[cfg(test)]
mod tests;
