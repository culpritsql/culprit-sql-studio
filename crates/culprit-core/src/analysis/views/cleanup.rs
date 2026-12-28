//! The report on what the rows of one capture say about cleanup.

#[cfg(engine_answers = "cleanup")]
use crate::facts::EngineFact;
use crate::{Observation, facts::ask};
use culprit_check_kit::own_cleanup::{CleanupParts, invalid_cleanup};
#[cfg(engine_answers = "cleanup")]
use culprit_check_kit::own_cleanup::{CleanupSample, OwnCleanup};
use culprit_checks::views::cleanup as shared;
use culprit_model::{Result, SourceOutcome, cleanup_report::CleanupReport, locate_error};
#[cfg(engine_answers = "cleanup")]
use culprit_protocol::own_rows::Lends;

/// `sources` are the caller's exact selection for this report, including those that failed without a row. The rows are all
/// of one engine, and it explains them.
pub fn explain(rows: &[&Observation], sources: &[SourceOutcome]) -> Result<CleanupReport> {
    #[cfg(engine_answers = "cleanup")]
    fn of<Own>(_: &Own, rows: &[&Observation], sources: &[SourceOutcome]) -> Result<CleanupReport>
    where
        Own: OwnCleanup + Clone,
        EngineFact: Lends<Own>,
    {
        let rows = rows.iter().map(|row| CleanupSample::<Own>::kept(*row)).collect::<Option<Vec<_>>>();
        shared::explain(&rows.ok_or_else(|| locate_error!(invalid_cleanup()))?, sources)
    }
    let Some(first) = rows.first() else { return shared::explain_parts(CleanupParts::default(), sources) };
    let refused = || locate_error!(invalid_cleanup());
    ask!(cleanup, first.body.engine_fact().ok_or_else(refused)?, |own| of(own, rows, sources), Err(refused()))
}

#[cfg(test)]
mod tests;
