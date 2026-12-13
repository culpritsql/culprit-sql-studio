//! Bind retained native tuning observations to the owner's pure tuning interpreter.
use crate::{
    facts::{EngineFact, MssqlFact},
    telemetry::{TuningFact, TuningObservation},
};
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::workload_advice::tuning::report::{self as owner, TuningDetail, TuningRow};
use culprit_mssql_portable::reports::tuning::TuningReport;

pub fn explain(observations: &[&TuningObservation], sources: &[SourceOutcome]) -> Result<TuningReport> {
    owner::check_row_limit(observations.len())?;
    let rows = observations
        .iter()
        .map(|row| {
            if !row.is_valid() {
                return Err(locate_error!(owner::invalid()));
            }
            let detail = match &row.fact {
                TuningFact::Engine(EngineFact::Mssql(MssqlFact::MssqlTuningAutomaticOption(value))) => {
                    TuningDetail::Automatic(value)
                }
                TuningFact::Engine(EngineFact::Mssql(MssqlFact::MssqlTuningRecommendation(value))) => {
                    TuningDetail::Recommendation(value)
                }
                TuningFact::Engine(EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(value))) => {
                    TuningDetail::Forced(value)
                }
                TuningFact::Engine(EngineFact::Mssql(MssqlFact::MssqlTuningQueryHint(value))) => {
                    TuningDetail::Hint(value)
                }
                _ => return Err(locate_error!(owner::invalid())),
            };
            Ok(TuningRow {
                source: row.source.as_str(),
                key: row.fact.key(),
                attribution_complete: row.fact.attribution_is_complete(),
                detail,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    owner::explain(&rows, sources)
}

#[cfg(test)]
mod tests;
